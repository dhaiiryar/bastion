package app.bastion.mobile.data

import android.content.Context
import app.bastion.mobile.core.AllowanceEngine
import app.bastion.mobile.core.ClockGuard
import app.bastion.mobile.core.ComputedAllowanceState
import app.bastion.mobile.core.CoreBlock
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreLock
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.ReminderPlanner
import app.bastion.mobile.core.ReminderScheduler
import app.bastion.mobile.core.UsageBucketSample
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uniffi.bastion_mobile_ffi.FfiBreakPhase
import uniffi.bastion_mobile_ffi.FfiProof
import uniffi.bastion_mobile_ffi.MobileFfiException
import uniffi.bastion_mobile_ffi.PolicyMatchResult
import uniffi.bastion_mobile_ffi.checkBlockChange
import uniffi.bastion_mobile_ffi.createPasswordLockJson
import uniffi.bastion_mobile_ffi.createRandomTextLockJson
import uniffi.bastion_mobile_ffi.createRestartLockJson
import uniffi.bastion_mobile_ffi.createTimerLockJson
import uniffi.bastion_mobile_ffi.evaluateBreakCycle
import uniffi.bastion_mobile_ffi.evaluatePolicyActiveBlockIds
import uniffi.bastion_mobile_ffi.inspectAndroidAppPolicy
import uniffi.bastion_mobile_ffi.inspectDomainPolicy
import uniffi.bastion_mobile_ffi.inspectUrlPolicy
import uniffi.bastion_mobile_ffi.isLockEngaged
import uniffi.bastion_mobile_ffi.localDateKey
import uniffi.bastion_mobile_ffi.localWeekKey
import uniffi.bastion_mobile_ffi.validateBlockSettingsJson
import java.security.SecureRandom
import java.util.TimeZone
import java.util.UUID

/** Outcome of a change-policy-guarded block mutation. */
sealed interface MutationResult {
    data object Success : MutationResult
    data class Rejected(val message: String, val invalidProof: Boolean = false) : MutationResult
    data class Error(val message: String) : MutationResult
}

/** Computed snapshot handed to both the TUN DNS relay and foreground app blocker. */
data class RuntimePolicyBundle(
    val blocksJson: String,
    val managedBlocks: List<ManagedBlock>,
    val allowanceRemainingIds: List<String>,
    val onBreakIds: List<String>,
    val nowEpochSecs: Long,
    val tzId: String,
    val hasWebRules: Boolean,
    val hasAppRules: Boolean,
)

class BlockRepository(
    private val context: Context,
    private val db: BastionDatabase,
    private val clockGuard: ClockGuard,
) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
    private val random = SecureRandom()

    fun observePreferences(): Flow<AppPreferencesEntity> =
        db.preferencesDao().observe().combine(db.blockDao().observeAll()) { prefs, _ ->
            prefs ?: AppPreferencesEntity()
        }

    fun observeBlocks(): Flow<List<BlockEntity>> = db.blockDao().observeAll()

    suspend fun getPreferences(): AppPreferencesEntity = db.preferencesDao().get() ?: AppPreferencesEntity()

    suspend fun updatePreferences(transform: (AppPreferencesEntity) -> AppPreferencesEntity): AppPreferencesEntity {
        val current = getPreferences()
        val updated = transform(current).copy(singletonId = 1)
        db.preferencesDao().upsert(updated)
        rescheduleReminders()
        return updated
    }

    suspend fun persistClockAnchor() {
        val a = clockGuard.persistedAnchor()
        db.clockAnchorDao().upsert(
            ClockAnchorEntity(
                singletonId = 1,
                bootCount = a.bootCount,
                wallAnchorSecs = a.wallAnchorSecs,
                elapsedAnchorSecs = a.elapsedAnchorSecs,
                highWaterWallSecs = a.highWaterWallSecs,
            ),
        )
    }

    suspend fun loadRuntimeBundle(): RuntimePolicyBundle {
        val nowSecs = clockGuard.effectiveNowSecs()
        val tzId = TimeZone.getDefault().id
        val dateKey = localDateKey(nowSecs, tzId)
        val weekKey = localWeekKey(nowSecs, tzId)
        val bootId = clockGuard.status().bootCount.toString()

        val entities = db.blockDao().getAll()
        val parsedPairs = entities.mapNotNull { entity ->
            try {
                entity to json.decodeFromString<CoreBlock>(entity.json)
            } catch (_: Throwable) {
                null
            }
        }
        val usageSince = nowSecs - 8L * 86_400L
        val allUsage = db.usageDao().getSince(usageSince).map {
            UsageBucketSample(
                target = it.target,
                dateKey = it.dateKey,
                weekKey = it.weekKey,
                bucketEpochSecs = it.bucketEpochSecs,
                durationSecs = it.durationSecs,
            )
        }

        val allowanceRemainingIds = mutableListOf<String>()
        val onBreakIds = mutableListOf<String>()

        val partialManaged = parsedPairs.map { (entity, block) ->
            val allowance = block.settings.allowance?.let { cfg ->
                val targets = blockTargets(block.settings)
                val matching = allUsage.filter { it.target in targets }
                AllowanceEngine.evaluate(
                    blockId = block.id,
                    blockName = block.settings.name,
                    refillKind = cfg.refillPeriod.kind,
                    limitSecs = cfg.dailyLimitSecs,
                    dateKey = dateKey,
                    weekKey = weekKey,
                    rollingWindowSecs = cfg.refillPeriod.windowSecs,
                    sessionStartEpochSecs = entity.sessionStartEpochSecs,
                    nowEpochSecs = nowSecs,
                    matchingSamples = matching,
                )
            }
            if (allowance != null && !allowance.exhausted) {
                allowanceRemainingIds.add(block.id)
            }

            var breakPhase: String? = null
            var breakRemaining: Long? = null
            val breaks = block.settings.breaks
            val anchor = entity.breakAnchorEpochSecs
            if (breaks != null && anchor != null && block.settings.enabled) {
                try {
                    val status = evaluateBreakCycle(
                        breaks.workSecs.toUInt(),
                        breaks.breakSecs.toUInt(),
                        anchor,
                        nowSecs,
                    )
                    breakPhase = if (status.phase == FfiBreakPhase.BREAK) "break" else "work"
                    breakRemaining = status.remainingSecs.toLong()
                    if (status.phase == FfiBreakPhase.BREAK) {
                        onBreakIds.add(block.id)
                    }
                } catch (_: Throwable) {
                }
            }

            val lockedNow = try {
                val lockJson = json.encodeToString(block.lock)
                isLockEngaged(lockJson, nowSecs, tzId, bootId)
            } catch (_: Throwable) {
                false
            }

            ManagedBlock(
                block = block,
                createdAtSecs = entity.createdAtSecs,
                updatedAtSecs = entity.updatedAtSecs,
                breakAnchorEpochSecs = entity.breakAnchorEpochSecs,
                sessionStartEpochSecs = entity.sessionStartEpochSecs,
                activeNow = false,
                lockedNow = lockedNow,
                allowance = allowance,
                breakPhase = breakPhase,
                breakRemainingSecs = breakRemaining,
            )
        }

        val blocksJson = json.encodeToString(partialManaged.map { it.block })
        val activeIds = try {
            evaluatePolicyActiveBlockIds(
                blocksJson = blocksJson,
                allowanceRemainingIds = allowanceRemainingIds,
                onBreakIds = onBreakIds,
                nowEpochSecs = nowSecs,
                tzId = tzId,
            ).toSet()
        } catch (_: Throwable) {
            emptySet()
        }

        val hydrated = partialManaged.map { it.copy(activeNow = it.id in activeIds) }
        val hasWeb = hydrated.any {
            it.enabled && (it.block.settings.mode == "allowlist" || it.block.settings.webRules.isNotEmpty())
        }
        val hasApp = hydrated.any { it.enabled && it.block.settings.appRules.isNotEmpty() }

        return RuntimePolicyBundle(
            blocksJson = blocksJson,
            managedBlocks = hydrated,
            allowanceRemainingIds = allowanceRemainingIds,
            onBreakIds = onBreakIds,
            nowEpochSecs = nowSecs,
            tzId = tzId,
            hasWebRules = hasWeb,
            hasAppRules = hasApp,
        )
    }

    suspend fun createBlock(
        settings: CoreBlockSettings,
        lock: CoreLock = CoreLock(kind = "none"),
    ): MutationResult {
        return try {
            val rawSettings = json.encodeToString(settings)
            val normalizedJson = validateBlockSettingsJson(rawSettings)
            val normalized = json.decodeFromString<CoreBlockSettings>(normalizedJson)
            val now = clockGuard.effectiveNowSecs()
            val id = UUID.randomUUID().toString()
            val block = CoreBlock(id = id, settings = normalized, lock = lock)
            val entity = BlockEntity(
                id = id,
                json = json.encodeToString(block),
                createdAtSecs = now,
                updatedAtSecs = now,
                breakAnchorEpochSecs = if (normalized.breaks != null) now else null,
                sessionStartEpochSecs = now,
            )
            db.blockDao().upsert(entity)
            persistClockAnchor()
            rescheduleReminders()
            MutationResult.Success
        } catch (e: MobileFfiException) {
            MutationResult.Error(e.message ?: "Invalid block settings")
        } catch (t: Throwable) {
            MutationResult.Error(t.message ?: t::class.java.simpleName)
        }
    }

    suspend fun updateBlock(
        blockId: String,
        proposedSettings: CoreBlockSettings,
        proposedLock: CoreLock,
        proof: FfiProof = FfiProof.None,
    ): MutationResult {
        val currentEntity = db.blockDao().getById(blockId)
            ?: return MutationResult.Error("Block not found")
        return try {
            val normalizedJson = validateBlockSettingsJson(json.encodeToString(proposedSettings))
            val normalized = json.decodeFromString<CoreBlockSettings>(normalizedJson)
            val currentBlock = json.decodeFromString<CoreBlock>(currentEntity.json)
            val proposedBlock = CoreBlock(id = blockId, settings = normalized, lock = proposedLock)
            val now = clockGuard.effectiveNowSecs()
            val tzId = TimeZone.getDefault().id
            val bootId = clockGuard.status().bootCount.toString()

            checkBlockChange(
                currentBlockJson = json.encodeToString(currentBlock),
                proposedBlockJson = json.encodeToString(proposedBlock),
                nowEpochSecs = now,
                tzId = tzId,
                bootId = bootId,
                proof = proof,
            )

            val breakAnchor = when {
                normalized.breaks == null -> null
                currentEntity.breakAnchorEpochSecs == null -> now
                else -> currentEntity.breakAnchorEpochSecs
            }
            val sessionStart = if (!currentBlock.settings.enabled && normalized.enabled) {
                now
            } else {
                currentEntity.sessionStartEpochSecs ?: now
            }

            db.blockDao().upsert(
                currentEntity.copy(
                    json = json.encodeToString(proposedBlock),
                    updatedAtSecs = now,
                    breakAnchorEpochSecs = breakAnchor,
                    sessionStartEpochSecs = sessionStart,
                ),
            )
            persistClockAnchor()
            rescheduleReminders()
            MutationResult.Success
        } catch (e: MobileFfiException.PolicyRejected) {
            MutationResult.Rejected(e.detail, invalidProof = false)
        } catch (e: MobileFfiException.PolicyInvalidProof) {
            MutationResult.Rejected(e.detail, invalidProof = true)
        } catch (e: MobileFfiException) {
            MutationResult.Error(e.message ?: "Change rejected")
        } catch (t: Throwable) {
            MutationResult.Error(t.message ?: t::class.java.simpleName)
        }
    }

    suspend fun deleteBlock(blockId: String, proof: FfiProof = FfiProof.None): MutationResult {
        val currentEntity = db.blockDao().getById(blockId)
            ?: return MutationResult.Error("Block not found")
        return try {
            val now = clockGuard.effectiveNowSecs()
            val tzId = TimeZone.getDefault().id
            val bootId = clockGuard.status().bootCount.toString()
            checkBlockChange(
                currentBlockJson = currentEntity.json,
                proposedBlockJson = null,
                nowEpochSecs = now,
                tzId = tzId,
                bootId = bootId,
                proof = proof,
            )
            db.blockDao().deleteById(blockId)
            persistClockAnchor()
            rescheduleReminders()
            MutationResult.Success
        } catch (e: MobileFfiException.PolicyRejected) {
            MutationResult.Rejected(e.detail, invalidProof = false)
        } catch (e: MobileFfiException.PolicyInvalidProof) {
            MutationResult.Rejected(e.detail, invalidProof = true)
        } catch (t: Throwable) {
            MutationResult.Error(t.message ?: t::class.java.simpleName)
        }
    }

    suspend fun resetBreakAnchor(blockId: String) {
        val current = db.blockDao().getById(blockId) ?: return
        val now = clockGuard.effectiveNowSecs()
        db.blockDao().upsert(current.copy(breakAnchorEpochSecs = now, updatedAtSecs = now))
    }

    suspend fun recordForegroundUsage(packageName: String, deltaSecs: Long) {
        if (packageName.isBlank() || deltaSecs <= 0L) return
        val now = clockGuard.effectiveNowSecs()
        val tzId = TimeZone.getDefault().id
        val dateKey = localDateKey(now, tzId)
        val weekKey = localWeekKey(now, tzId)
        val bucketEpoch = (now / 60L) * 60L
        val target = "android:$packageName"
        val existing = db.usageDao().getBucket(target, bucketEpoch)
        val newDuration = (existing?.durationSecs ?: 0L) + deltaSecs
        db.usageDao().upsert(
            UsageRecordEntity(
                target = target,
                dateKey = dateKey,
                weekKey = weekKey,
                bucketEpochSecs = bucketEpoch,
                durationSecs = newDuration,
            ),
        )
        // Retain 8 days of buckets for weekly and 7-day rolling allowances.
        db.usageDao().pruneBefore(now - 8L * 86_400L)
    }

    suspend fun claimDueAllowanceWarnings(block: ManagedBlock, prefs: AppPreferencesEntity): List<Long> {
        if (!prefs.allowanceWarningsEnabled) return emptyList()
        val allowance = block.allowance ?: return emptyList()
        val thresholds = prefs.allowanceThresholdsCsv
            .split(',')
            .mapNotNull { it.trim().toLongOrNull() }
            .ifEmpty { AllowanceEngine.DEFAULT_WARNING_THRESHOLDS_SECS }
        val already = db.reminderDao().getFiredWarningThresholds(block.id, allowance.periodKey).toSet()
        val due = AllowanceEngine.dueWarningThresholds(allowance, thresholds, already)
        val now = clockGuard.effectiveNowSecs()
        for (threshold in due) {
            db.reminderDao().markAllowanceWarningFired(
                FiredAllowanceWarningEntity(
                    blockId = block.id,
                    periodKey = allowance.periodKey,
                    thresholdSecs = threshold,
                    firedAtEpochSecs = now,
                ),
            )
        }
        return due
    }

    suspend fun testDomain(host: String): PolicyMatchResult {
        val bundle = loadRuntimeBundle()
        return inspectDomainPolicy(
            blocksJson = bundle.blocksJson,
            host = host,
            allowanceRemainingIds = bundle.allowanceRemainingIds,
            onBreakIds = bundle.onBreakIds,
            nowEpochSecs = bundle.nowEpochSecs,
            tzId = bundle.tzId,
        )
    }

    suspend fun testUrl(url: String): PolicyMatchResult {
        val bundle = loadRuntimeBundle()
        return inspectUrlPolicy(
            blocksJson = bundle.blocksJson,
            url = url,
            allowanceRemainingIds = bundle.allowanceRemainingIds,
            onBreakIds = bundle.onBreakIds,
            nowEpochSecs = bundle.nowEpochSecs,
            tzId = bundle.tzId,
        )
    }

    suspend fun testApp(packageName: String): PolicyMatchResult {
        val bundle = loadRuntimeBundle()
        return inspectAndroidAppPolicy(
            blocksJson = bundle.blocksJson,
            packageName = packageName,
            allowanceRemainingIds = bundle.allowanceRemainingIds,
            onBreakIds = bundle.onBreakIds,
            nowEpochSecs = bundle.nowEpochSecs,
            tzId = bundle.tzId,
        )
    }

    suspend fun rescheduleReminders(): Boolean {
        val prefs = getPreferences()
        val bundle = loadRuntimeBundle()
        val next = ReminderPlanner.nextReminder(
            blocks = bundle.managedBlocks,
            enabled = prefs.remindersEnabled,
            leadMinutes = prefs.reminderLeadMinutes,
            nowEpochSecs = bundle.nowEpochSecs,
            tzId = bundle.tzId,
        )
        return ReminderScheduler.scheduleNext(context, next)
    }

    suspend fun tryClaimReminderFire(blockId: String, startEpochSecs: Long): Boolean {
        val now = clockGuard.effectiveNowSecs()
        db.reminderDao().pruneExpired(now - 3600L)
        if (db.reminderDao().hasFired(blockId, startEpochSecs)) return false
        db.reminderDao().markFired(
            FiredReminderEntity(
                blockId = blockId,
                startEpochSecs = startEpochSecs,
                firedAtEpochSecs = now,
            ),
        )
        return true
    }

    fun buildTimerLock(durationSecs: Long): CoreLock {
        val raw = createTimerLockJson(clockGuard.effectiveNowSecs(), durationSecs)
        return json.decodeFromString(raw)
    }

    fun buildRandomTextLock(length: Int): CoreLock {
        val raw = createRandomTextLockJson(length.toUShort())
        return json.decodeFromString(raw)
    }

    fun buildRestartLock(): CoreLock {
        val bootId = clockGuard.status().bootCount.toString()
        val raw = createRestartLockJson(bootId)
        return json.decodeFromString(raw)
    }

    fun buildPasswordLock(password: String): CoreLock {
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val raw = createPasswordLockJson(password, salt)
        return json.decodeFromString(raw)
    }

    fun generateChallenge(length: Int): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
        return buildString(length) {
            repeat(length) { append(alphabet[random.nextInt(alphabet.length)]) }
        }
    }

    private fun blockTargets(settings: CoreBlockSettings): Set<String> = settings.appRules.toSet()
}
