package app.bastion.mobile.data

import android.content.Context
import androidx.room.withTransaction
import app.bastion.mobile.core.AccessibilityDisclosurePolicy
import app.bastion.mobile.core.AccessibilityRuntimeState
import app.bastion.mobile.core.AllowanceEngine
import app.bastion.mobile.core.BridgeAllowanceStatus
import app.bastion.mobile.core.BridgeAllowancesResponse
import app.bastion.mobile.core.BridgeCheckUrlResponse
import app.bastion.mobile.core.BridgeHeartbeatResponse
import app.bastion.mobile.core.BridgePairResult
import app.bastion.mobile.core.BridgeStatusResponse
import app.bastion.mobile.core.BridgeUsageAckResponse
import app.bastion.mobile.core.ClockGuard
import app.bastion.mobile.core.ComputedAllowanceState
import app.bastion.mobile.core.CoreBlock
import app.bastion.mobile.core.CoreBlockSettings
import app.bastion.mobile.core.CoreLock
import app.bastion.mobile.core.DuplicateStrategy
import app.bastion.mobile.core.FirefoxBridgeAllowanceMatcher
import app.bastion.mobile.core.FirefoxBridgeSecurity
import app.bastion.mobile.core.ImportMode
import app.bastion.mobile.core.ImportPlanDto
import app.bastion.mobile.core.ImportPreview
import app.bastion.mobile.core.MAX_IMPORT_JSON_BYTES
import app.bastion.mobile.core.ManagedBlock
import app.bastion.mobile.core.ReminderPlanner
import app.bastion.mobile.core.ReminderScheduler
import app.bastion.mobile.core.SafeRecovery
import app.bastion.mobile.core.ScheduledReminder
import app.bastion.mobile.core.UsageBucketSample
import app.bastion.mobile.core.deviceowner.DeviceOwnerApplyResult
import app.bastion.mobile.core.deviceowner.DeviceOwnerPolicyPlanner
import app.bastion.mobile.core.deviceowner.DeviceOwnerReleaseResult
import app.bastion.mobile.core.deviceowner.LockEngagement
import app.bastion.mobile.dpc.DeviceOwnerBackendFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uniffi.bastion_mobile_ffi.FfiBreakPhase
import uniffi.bastion_mobile_ffi.FfiProof
import uniffi.bastion_mobile_ffi.MobileFfiException
import uniffi.bastion_mobile_ffi.PolicyMatchResult
import uniffi.bastion_mobile_ffi.blockBlocksUrl
import uniffi.bastion_mobile_ffi.checkBlockChange
import uniffi.bastion_mobile_ffi.createPasswordLockJson
import uniffi.bastion_mobile_ffi.createRandomTextLockJson
import uniffi.bastion_mobile_ffi.createRestartLockJson
import uniffi.bastion_mobile_ffi.createTimerLockJson
import uniffi.bastion_mobile_ffi.evaluateBreakCycle
import uniffi.bastion_mobile_ffi.evaluatePolicyActiveBlockIds
import uniffi.bastion_mobile_ffi.exportBlocksJson
import uniffi.bastion_mobile_ffi.inspectAndroidAppPolicy
import uniffi.bastion_mobile_ffi.inspectDomainPolicy
import uniffi.bastion_mobile_ffi.inspectUrlPolicy
import uniffi.bastion_mobile_ffi.isLockEngaged
import uniffi.bastion_mobile_ffi.verifyLockProof
import uniffi.bastion_mobile_ffi.localDateKey
import uniffi.bastion_mobile_ffi.localWeekKey
import uniffi.bastion_mobile_ffi.FfiSyncResult
import uniffi.bastion_mobile_ffi.planImportBlocksJson
import uniffi.bastion_mobile_ffi.previewImportBlocksJson
import uniffi.bastion_mobile_ffi.syncPairWithPeer
import uniffi.bastion_mobile_ffi.syncWithPairedPeer
import uniffi.bastion_mobile_ffi.validateBlockSettingsJson
import uniffi.bastion_mobile_ffi.webRuleMatchesDomain
import java.security.SecureRandom
import java.time.Instant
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
    private val clockGuardProvider: suspend () -> ClockGuard,
    private val onPolicyChanged: () -> Unit = {},
    private val reminderScheduler: (ScheduledReminder?) -> Boolean = { ReminderScheduler.scheduleNext(context, it) },
) {
    constructor(
        context: Context,
        db: BastionDatabase,
        clockGuard: ClockGuard,
        onPolicyChanged: () -> Unit = {},
        reminderScheduler: (ScheduledReminder?) -> Boolean = { ReminderScheduler.scheduleNext(context, it) },
    ) : this(context, db, { clockGuard }, onPolicyChanged, reminderScheduler)

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
    private val random = SecureRandom()
    private val importMutex = Mutex()
    private val prefsMutex = Mutex()
    private val deviceOwnerMutex = Mutex()

    fun observePreferences(): Flow<AppPreferencesEntity> =
        db.preferencesDao().observe().map { it ?: AppPreferencesEntity() }

    fun observeBlocks(): Flow<List<BlockEntity>> = db.blockDao().observeAll()

    fun observeSyncPeers(): Flow<List<SyncPeerEntity>> = db.syncPeerDao().observeAll()

    suspend fun removeSyncPeer(peerId: String) = withContext(Dispatchers.IO) {
        db.syncPeerDao().deleteById(peerId)
    }

    private suspend fun ensureSyncDeviceId(): AppPreferencesEntity = prefsMutex.withLock {
        val current = db.preferencesDao().get() ?: AppPreferencesEntity()
        if (current.syncDeviceId.isNotBlank()) return@withLock current
        val updated = current.copy(singletonId = 1, syncDeviceId = UUID.randomUUID().toString())
        db.preferencesDao().upsert(updated)
        updated
    }

    suspend fun pairAndSyncWithDesktop(
        pairingUri: String,
        endpointOverride: String?,
    ): Result<FfiSyncResult> = importMutex.withLock {
        withContext(Dispatchers.IO) {
            runCatching {
                val prefs = ensureSyncDeviceId()
                val clockGuard = clockGuardProvider()
                val nowSecs = clockGuard.effectiveNowSecs()
                val tzId = TimeZone.getDefault().id
                val bootId = clockGuard.status().bootCount.toString()
                val localBlocks = parseStoredBlocksOrThrow(db.blockDao().getAll())

                val result = syncPairWithPeer(
                    pairingUri = pairingUri.trim(),
                    endpointOverride = endpointOverride?.trim()?.takeIf { it.isNotEmpty() },
                    localDeviceId = prefs.syncDeviceId,
                    localDeviceName = prefs.syncDeviceName.ifBlank { "Bastion Android" },
                    localRevision = prefs.syncLocalRevision.toULong(),
                    localBlocksJson = json.encodeToString(localBlocks),
                    nowEpochSecs = nowSecs,
                    tzId = tzId,
                    bootId = bootId,
                )
                persistSyncResult(result, nowSecs)
                result
            }
        }
    }

    suspend fun syncWithPeer(
        peerId: String,
        endpointOverride: String?,
    ): Result<FfiSyncResult> = importMutex.withLock {
        withContext(Dispatchers.IO) {
            runCatching {
                val prefs = ensureSyncDeviceId()
                val peer = db.syncPeerDao().getById(peerId)
                    ?: throw IllegalStateException("Selected sync peer is no longer paired.")
                val clockGuard = clockGuardProvider()
                val nowSecs = clockGuard.effectiveNowSecs()
                val tzId = TimeZone.getDefault().id
                val bootId = clockGuard.status().bootCount.toString()
                val localBlocks = parseStoredBlocksOrThrow(db.blockDao().getAll())
                val endpoint = endpointOverride?.trim()?.takeIf { it.isNotEmpty() } ?: peer.endpoint

                val result = syncWithPairedPeer(
                    peerId = peer.peerId,
                    endpoint = endpoint,
                    pskB64 = peer.pskB64,
                    minRemoteRevision = peer.lastKnownRemoteRevision.toULong(),
                    localDeviceId = prefs.syncDeviceId,
                    localDeviceName = prefs.syncDeviceName.ifBlank { "Bastion Android" },
                    localRevision = prefs.syncLocalRevision.toULong(),
                    localBlocksJson = json.encodeToString(localBlocks),
                    nowEpochSecs = nowSecs,
                    tzId = tzId,
                    bootId = bootId,
                )
                persistSyncResult(result, nowSecs)
                result
            }
        }
    }

    private suspend fun persistSyncResult(result: FfiSyncResult, nowSecs: Long) {
        val upserts = json.decodeFromString<List<CoreBlock>>(result.upsertsJson)
        var changed = false
        prefsMutex.withLock {
            db.withTransaction {
                val existingById = db.blockDao().getAll().associateBy { it.id }
                for (block in upserts) {
                    changed = true
                    val existing = existingById[block.id]
                    val prevBreaks = existing?.let {
                        runCatching { json.decodeFromString<CoreBlock>(it.json).settings.breaks }.getOrNull()
                    }
                    val breakAnchor = when {
                        block.settings.breaks == null -> null
                        prevBreaks != block.settings.breaks || existing?.breakAnchorEpochSecs == null -> nowSecs
                        else -> existing.breakAnchorEpochSecs
                    }
                    db.blockDao().upsert(
                        BlockEntity(
                            id = block.id,
                            json = json.encodeToString(block),
                            createdAtSecs = existing?.createdAtSecs ?: nowSecs,
                            updatedAtSecs = nowSecs,
                            breakAnchorEpochSecs = breakAnchor,
                            sessionStartEpochSecs = existing?.sessionStartEpochSecs ?: nowSecs,
                        ),
                    )
                }
                val currentPrefs = db.preferencesDao().get() ?: AppPreferencesEntity()
                val nextRevision = if (changed) currentPrefs.syncLocalRevision + 1L else currentPrefs.syncLocalRevision
                db.preferencesDao().upsert(currentPrefs.copy(singletonId = 1, syncLocalRevision = nextRevision))

                val existingPeer = db.syncPeerDao().getById(result.peerId)
                val remoteRev = if (result.remoteRevision > Long.MAX_VALUE.toULong()) {
                    Long.MAX_VALUE
                } else {
                    result.remoteRevision.toLong()
                }
                db.syncPeerDao().upsert(
                    SyncPeerEntity(
                        peerId = result.peerId,
                        peerName = result.peerName,
                        endpoint = result.endpoint,
                        pskB64 = result.pskB64,
                        lastSas = result.sas,
                        lastKnownRemoteRevision = maxOf(existingPeer?.lastKnownRemoteRevision ?: 0L, remoteRev),
                        lastLocalRevisionSent = nextRevision,
                        lastSyncedAtSecs = nowSecs,
                        createdAtSecs = existingPeer?.createdAtSecs ?: nowSecs,
                    ),
                )
            }
        }
        if (changed) {
            persistClockAnchor()
            rescheduleReminders()
            onPolicyChanged()
        }
    }

    suspend fun getPreferences(): AppPreferencesEntity = withContext(Dispatchers.IO) {
        db.preferencesDao().get() ?: AppPreferencesEntity()
    }

    suspend fun updatePreferences(transform: (AppPreferencesEntity) -> AppPreferencesEntity): AppPreferencesEntity {
        val updated = prefsMutex.withLock {
            withContext(Dispatchers.IO) {
                val current = db.preferencesDao().get() ?: AppPreferencesEntity()
                val next = transform(current).copy(singletonId = 1)
                db.preferencesDao().upsert(next)
                next
            }
        }
        rescheduleReminders()
        onPolicyChanged()
        return updated
    }

    suspend fun recordVpnStartupFailure(reason: String, atSecs: Long) = prefsMutex.withLock {
        withContext(Dispatchers.IO) {
            val current = db.preferencesDao().get() ?: AppPreferencesEntity()
            db.preferencesDao().upsert(
                current.copy(
                    singletonId = 1,
                    lastVpnRevokedReason = reason,
                    lastVpnRevokedAtSecs = atSecs,
                ),
            )
        }
    }

    suspend fun recordAccessibilityConsent(): AppPreferencesEntity {
        val acceptedAt = clockGuardProvider().effectiveNowSecs()
        return updatePreferences {
            it.copy(
                accessibilityOptInEnabled = true,
                accessibilityDisclosureAccepted = true,
                accessibilityDisclosureVersion = AccessibilityDisclosurePolicy.CURRENT_DISCLOSURE_VERSION,
                accessibilityDisclosureAcceptedAtSecs = acceptedAt,
            )
        }
    }

    suspend fun withdrawAccessibilityConsent(): AppPreferencesEntity {
        AccessibilityRuntimeState.clearDegraded()
        return updatePreferences {
            it.copy(
                accessibilityOptInEnabled = false,
                accessibilityDisclosureAccepted = false,
                accessibilityDisclosureVersion = 0,
                accessibilityDisclosureAcceptedAtSecs = null,
            )
        }
    }

    suspend fun persistClockAnchor() = withContext(Dispatchers.IO) {
        val guard = clockGuardProvider()
        // Evaluate drift first so persisted high-water mark reflects the latest reading.
        guard.effectiveNowSecs()
        val a = guard.persistedAnchor()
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

    suspend fun loadRuntimeBundle(): RuntimePolicyBundle = withContext(Dispatchers.IO) {
        val clockGuard = clockGuardProvider()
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
                val matching = allUsage.filter {
                    FirefoxBridgeAllowanceMatcher.matchesStoredTarget(
                        blockId = block.id,
                        appRules = block.settings.appRules,
                        target = it.target,
                    )
                }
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

        return@withContext RuntimePolicyBundle(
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
    ): MutationResult = withContext(Dispatchers.IO) {
        try {
            val clockGuard = clockGuardProvider()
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
            bumpSyncRevision()
            persistClockAnchor()
            rescheduleReminders()
            onPolicyChanged()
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
    ): MutationResult = withContext(Dispatchers.Default) {
        val currentEntity = withContext(Dispatchers.IO) { db.blockDao().getById(blockId) }
            ?: return@withContext MutationResult.Error("Block not found")
        try {
            val clockGuard = clockGuardProvider()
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

            withContext(Dispatchers.IO) {
                db.blockDao().upsert(
                    currentEntity.copy(
                        json = json.encodeToString(proposedBlock),
                        updatedAtSecs = now,
                        breakAnchorEpochSecs = breakAnchor,
                        sessionStartEpochSecs = sessionStart,
                    ),
                )
                bumpSyncRevision()
            }
            persistClockAnchor()
            rescheduleReminders()
            onPolicyChanged()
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

    suspend fun deleteBlock(blockId: String, proof: FfiProof = FfiProof.None): MutationResult =
        withContext(Dispatchers.Default) {
            val currentEntity = withContext(Dispatchers.IO) { db.blockDao().getById(blockId) }
                ?: return@withContext MutationResult.Error("Block not found")
            try {
                val clockGuard = clockGuardProvider()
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
                withContext(Dispatchers.IO) {
                    db.blockDao().deleteById(blockId)
                    bumpSyncRevision()
                }
                persistClockAnchor()
                rescheduleReminders()
                onPolicyChanged()
                MutationResult.Success
            } catch (e: MobileFfiException.PolicyRejected) {
                MutationResult.Rejected(e.detail, invalidProof = false)
            } catch (e: MobileFfiException.PolicyInvalidProof) {
                MutationResult.Rejected(e.detail, invalidProof = true)
            } catch (t: Throwable) {
                MutationResult.Error(t.message ?: t::class.java.simpleName)
            }
        }

    suspend fun resetBreakAnchor(blockId: String) = withContext(Dispatchers.IO) {
        val current = db.blockDao().getById(blockId) ?: return@withContext
        val now = clockGuardProvider().effectiveNowSecs()
        db.blockDao().upsert(current.copy(breakAnchorEpochSecs = now, updatedAtSecs = now))
        onPolicyChanged()
    }

    suspend fun recordForegroundUsage(packageName: String, deltaSecs: Long) {
        if (packageName.isBlank() || deltaSecs <= 0L) return
        recordUsageTarget("android:$packageName", deltaSecs)
    }

    private suspend fun recordUsageTarget(target: String, deltaSecs: Long) = withContext(Dispatchers.IO) {
        if (target.isBlank() || deltaSecs <= 0L) return@withContext
        val now = clockGuardProvider().effectiveNowSecs()
        val tzId = TimeZone.getDefault().id
        val dateKey = localDateKey(now, tzId)
        val weekKey = localWeekKey(now, tzId)
        val bucketEpoch = (now / 60L) * 60L
        db.withTransaction {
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
    }

    /** Records active tab usage against matching block allowances without storing full URLs. */
    suspend fun recordWebUsage(domain: String, durationSecs: Long, url: String? = null) {
        val normalized = FirefoxBridgeSecurity.normalizeWebDomain(domain) ?: return
        if (durationSecs <= 0L) return
        val bounded = durationSecs.coerceAtMost(FirefoxBridgeSecurity.MAX_USAGE_DURATION_SECS.toLong())
        val safeUrl = url?.takeIf { FirefoxBridgeSecurity.isValidHttpUrl(it) }
        val bundle = loadRuntimeBundle()
        val matchingIds = bundle.managedBlocks
            .filter { block ->
                block.enabled && block.allowance != null &&
                    blockMatchesWebUsage(block.block.settings, normalized, safeUrl)
            }
            .map { it.id }
        for (blockId in matchingIds) {
            recordUsageTarget(FirefoxBridgeAllowanceMatcher.blockTargetKey(blockId), bounded)
        }
    }

    /** Generates a fresh bearer token, persists only its SHA-256 hash, and returns the raw token once. */
    suspend fun generateFirefoxBridgeToken(): String {
        val token = FirefoxBridgeSecurity.generateToken(random)
        val hash = FirefoxBridgeSecurity.hashToken(token)
        updatePreferences {
            it.copy(
                firefoxBridgeTokenHash = hash,
                firefoxBridgePairedOrigin = null,
                firefoxBridgeLastHeartbeatAtSecs = null,
            )
        }
        return token
    }

    /** Clears stored pairing hash/origin so any previously paired extension is immediately rejected. */
    suspend fun revokeFirefoxBridgePairing() {
        updatePreferences {
            it.copy(
                firefoxBridgeTokenHash = null,
                firefoxBridgePairedOrigin = null,
                firefoxBridgeLastHeartbeatAtSecs = null,
            )
        }
    }

    /** Atomically pins [origin] on first pairing when the bridge is enabled and token still matches. */
    suspend fun pairFirefoxBridgeOrigin(origin: String, expectedTokenHash: String): BridgePairResult =
        prefsMutex.withLock {
            val normalized = FirefoxBridgeSecurity.normalizeMozExtensionOrigin(origin)
                ?: return@withLock BridgePairResult.OriginMismatch("Invalid extension origin.")
            val nowSecs = clockGuardProvider().effectiveNowSecs()
            var result: BridgePairResult = BridgePairResult.Paired(normalized)
            withContext(Dispatchers.IO) {
                val current = db.preferencesDao().get() ?: AppPreferencesEntity()
                if (!current.firefoxBridgeEnabled || current.firefoxBridgeTokenHash != expectedTokenHash) {
                    result = BridgePairResult.TokenRevoked("Pairing token was revoked or changed.")
                    return@withContext
                }
                val existing = current.firefoxBridgePairedOrigin
                if (!existing.isNullOrBlank() && !existing.equals(normalized, ignoreCase = true)) {
                    result = BridgePairResult.OriginMismatch("Bridge is already paired to another Firefox extension instance.")
                    return@withContext
                }
                db.preferencesDao().upsert(
                    current.copy(
                        singletonId = 1,
                        firefoxBridgePairedOrigin = normalized,
                        firefoxBridgeLastHeartbeatAtSecs = nowSecs,
                    ),
                )
            }
            result
        }

    suspend fun recordFirefoxBridgeHeartbeat(
        vpnRunning: Boolean,
        accessibilityActive: Boolean,
        expectedTokenHash: String,
    ): BridgeHeartbeatResponse {
        val nowSecs = clockGuardProvider().effectiveNowSecs()
        prefsMutex.withLock {
            withContext(Dispatchers.IO) {
                val current = db.preferencesDao().get() ?: AppPreferencesEntity()
                if (!current.firefoxBridgeEnabled || current.firefoxBridgeTokenHash != expectedTokenHash) {
                    return@withContext
                }
                db.preferencesDao().upsert(
                    current.copy(singletonId = 1, firefoxBridgeLastHeartbeatAtSecs = nowSecs),
                )
            }
        }
        val bundle = loadRuntimeBundle()
        val hasActiveWebBlocks = bundle.managedBlocks.any { block ->
            block.activeNow && (block.block.settings.mode == "allowlist" || block.block.settings.webRules.isNotEmpty())
        }
        return BridgeHeartbeatResponse(
            serverTime = Instant.now().toString(),
            activeWebBlocks = hasActiveWebBlocks,
            nextHeartbeatSecs = FirefoxBridgeSecurity.DEFAULT_NEXT_HEARTBEAT_SECS,
            backgroundAllowanceTracking = false,
            bridgeVersion = FirefoxBridgeSecurity.BRIDGE_VERSION,
            vpnRunning = vpnRunning,
            accessibilityActive = accessibilityActive,
        )
    }

    suspend fun bridgeStatusResponse(
        versionName: String,
        vpnRunning: Boolean,
        accessibilityActive: Boolean,
    ): BridgeStatusResponse {
        val bundle = loadRuntimeBundle()
        val dateKey = localDateKey(bundle.nowEpochSecs, bundle.tzId)
        val activeBlocks = bundle.managedBlocks.filter { it.activeNow }
        val activeWeb = activeBlocks.any {
            it.block.settings.mode == "allowlist" || it.block.settings.webRules.isNotEmpty()
        }
        return BridgeStatusResponse(
            daemonVersion = versionName,
            bridgeVersion = FirefoxBridgeSecurity.BRIDGE_VERSION,
            activeWebBlocks = activeWeb,
            activeBlockCount = activeBlocks.size,
            lockedBlockCount = bundle.managedBlocks.count { it.lockedNow },
            vpnRunning = vpnRunning,
            accessibilityActive = accessibilityActive,
            serverTime = Instant.now().toString(),
            nextHeartbeatSecs = FirefoxBridgeSecurity.DEFAULT_NEXT_HEARTBEAT_SECS,
            allowances = buildBridgeAllowances(bundle.managedBlocks, dateKey),
        )
    }

    suspend fun bridgeAllowancesResponse(): BridgeAllowancesResponse {
        val bundle = loadRuntimeBundle()
        val dateKey = localDateKey(bundle.nowEpochSecs, bundle.tzId)
        return BridgeAllowancesResponse(allowances = buildBridgeAllowances(bundle.managedBlocks, dateKey))
    }

    suspend fun checkBridgeUrl(url: String): BridgeCheckUrlResponse {
        val bundle = loadRuntimeBundle()
        val match = inspectUrlPolicy(
            blocksJson = bundle.blocksJson,
            url = url,
            allowanceRemainingIds = bundle.allowanceRemainingIds,
            onBreakIds = bundle.onBreakIds,
            nowEpochSecs = bundle.nowEpochSecs,
            tzId = bundle.tzId,
        )
        val normalizedHost = try {
            val host = java.net.URI(url).host.orEmpty()
            FirefoxBridgeSecurity.normalizeWebDomain(host)
        } catch (_: Throwable) {
            null
        }
        val minRemaining = if (!match.blocked && normalizedHost != null) {
            bundle.managedBlocks
                .filter { block ->
                    block.enabled && block.allowance != null && !block.allowance.exhausted &&
                        blockMatchesWebUsage(block.block.settings, normalizedHost, url)
                }
                .mapNotNull { it.allowance?.remainingSecs }
                .minOrNull()
        } else {
            null
        }
        return BridgeCheckUrlResponse(
            url = url,
            blocked = match.blocked,
            matchedBlocks = match.matchedBlockIds,
            matchedBlockNames = match.matchedBlockNames,
            allowanceRemainingSecs = minRemaining,
        )
    }

    suspend fun reportBridgeUsage(
        domain: String,
        durationSecs: Int,
        url: String? = null,
    ): BridgeUsageAckResponse {
        val normalized = FirefoxBridgeSecurity.normalizeWebDomain(domain)
            ?: return BridgeUsageAckResponse(recordedSecs = 0, triggeredBlocks = emptyList())
        val safeUrl = url?.takeIf { FirefoxBridgeSecurity.isValidHttpUrl(it) }
        val before = loadRuntimeBundle()
        val wasExhausted = before.managedBlocks
            .filter { it.allowance?.exhausted == true }
            .map { it.id }
            .toSet()

        recordWebUsage(normalized, durationSecs.toLong(), safeUrl)
        val after = loadRuntimeBundle()
        val matchingAfter = after.managedBlocks.filter { block ->
            block.enabled && block.allowance != null &&
                blockMatchesWebUsage(block.block.settings, normalized, safeUrl)
        }
        val triggered = matchingAfter
            .filter { it.allowance?.exhausted == true && it.id !in wasExhausted }
            .map { it.id }
        val minRemaining = matchingAfter
            .mapNotNull { it.allowance?.remainingSecs }
            .minOrNull()
        if (triggered.isNotEmpty()) {
            onPolicyChanged()
        }
        return BridgeUsageAckResponse(
            recordedSecs = durationSecs,
            triggeredBlocks = triggered,
            allowanceRemainingSecs = minRemaining,
        )
    }

    private fun buildBridgeAllowances(blocks: List<ManagedBlock>, dateKey: String): List<BridgeAllowanceStatus> =
        blocks.mapNotNull { block ->
            val al = block.allowance ?: return@mapNotNull null
            BridgeAllowanceStatus(
                blockId = al.blockId,
                blockName = al.blockName,
                date = dateKey,
                dailyLimitSecs = al.limitSecs,
                usedSecs = al.usedSecs,
                remainingSecs = al.remainingSecs,
                exhausted = al.exhausted,
                countBackground = block.block.settings.allowance?.countBackground ?: false,
            )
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
        val now = clockGuardProvider().effectiveNowSecs()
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
        val firedKeys = withContext(Dispatchers.IO) {
            db.reminderDao().pruneExpired(bundle.nowEpochSecs - 3600L)
            db.reminderDao().getAllFired().map { it.blockId to it.startEpochSecs }.toSet()
        }
        val next = ReminderPlanner.nextReminder(
            blocks = bundle.managedBlocks,
            enabled = prefs.remindersEnabled,
            leadMinutes = prefs.reminderLeadMinutes,
            nowEpochSecs = bundle.nowEpochSecs,
            tzId = bundle.tzId,
            firedKeys = firedKeys,
        )
        return reminderScheduler(next)
    }

    suspend fun tryClaimReminderFire(blockId: String, startEpochSecs: Long): Boolean = withContext(Dispatchers.IO) {
        val now = clockGuardProvider().effectiveNowSecs()
        db.reminderDao().pruneExpired(now - 3600L)
        if (db.reminderDao().hasFired(blockId, startEpochSecs)) return@withContext false
        db.reminderDao().markFired(
            FiredReminderEntity(
                blockId = blockId,
                startEpochSecs = startEpochSecs,
                firedAtEpochSecs = now,
            ),
        )
        true
    }

    suspend fun buildTimerLock(durationSecs: Long): CoreLock {
        val raw = createTimerLockJson(clockGuardProvider().effectiveNowSecs(), durationSecs)
        return json.decodeFromString(raw)
    }

    fun buildRandomTextLock(length: Int): CoreLock {
        val raw = createRandomTextLockJson(length.toUShort())
        return json.decodeFromString(raw)
    }

    suspend fun buildRestartLock(): CoreLock {
        val bootId = clockGuardProvider().status().bootCount.toString()
        val raw = createRestartLockJson(bootId)
        return json.decodeFromString(raw)
    }

    suspend fun buildPasswordLock(password: String): CoreLock = withContext(Dispatchers.Default) {
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val raw = createPasswordLockJson(password, salt)
        json.decodeFromString(raw)
    }

    fun generateChallenge(length: Int): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
        return buildString(length) {
            repeat(length) { append(alphabet[random.nextInt(alphabet.length)]) }
        }
    }

    private fun parseStoredBlocksOrThrow(entities: List<BlockEntity>): List<CoreBlock> =
        entities.map { entity ->
            try {
                json.decodeFromString<CoreBlock>(entity.json)
            } catch (t: Throwable) {
                throw IllegalStateException("Stored block ${entity.id} could not be parsed: ${t.message ?: t::class.java.simpleName}", t)
            }
        }

    /** Exports all stored blocks as a versioned, secret-stripped JSON envelope. */
    suspend fun exportBlocks(): Result<Pair<String, Int>> = withContext(Dispatchers.IO) {
        runCatching {
            val clockGuard = clockGuardProvider()
            val nowSecs = clockGuard.effectiveNowSecs()
            val blocks = parseStoredBlocksOrThrow(db.blockDao().getAll())
            val exported = exportBlocksJson(json.encodeToString(blocks), nowSecs)
            exported to blocks.size
        }
    }

    /** Validates and previews an import file against current stored blocks without mutating Room. */
    suspend fun previewImport(
        rawJson: String,
        mode: ImportMode,
        duplicateStrategy: DuplicateStrategy,
    ): Result<ImportPreview> = withContext(Dispatchers.Default) {
        if (rawJson.toByteArray(Charsets.UTF_8).size > MAX_IMPORT_JSON_BYTES) {
            return@withContext Result.failure(IllegalArgumentException("Export file exceeds the 5 MiB size limit."))
        }
        runCatching {
            val clockGuard = clockGuardProvider()
            val nowSecs = clockGuard.effectiveNowSecs()
            val tzId = TimeZone.getDefault().id
            val bootId = clockGuard.status().bootCount.toString()
            val existingBlocks = parseStoredBlocksOrThrow(withContext(Dispatchers.IO) { db.blockDao().getAll() })
            val previewRaw = previewImportBlocksJson(
                existingBlocksJson = json.encodeToString(existingBlocks),
                importJson = rawJson,
                mode = mode.wireValue,
                duplicateStrategy = duplicateStrategy.wireValue,
                nowEpochSecs = nowSecs,
                tzId = tzId,
                bootId = bootId,
            )
            json.decodeFromString<ImportPreview>(previewRaw)
        }
    }

    /** Atomically reads, plans, and applies a validated import plan inside one Room transaction. */
    suspend fun applyImport(
        rawJson: String,
        mode: ImportMode,
        duplicateStrategy: DuplicateStrategy,
    ): Result<ImportPreview> = importMutex.withLock {
        withContext(Dispatchers.IO) {
            if (rawJson.toByteArray(Charsets.UTF_8).size > MAX_IMPORT_JSON_BYTES) {
                return@withContext Result.failure(IllegalArgumentException("Export file exceeds the 5 MiB size limit."))
            }
            val result = runCatching {
                val clockGuard = clockGuardProvider()
                val nowSecs = clockGuard.effectiveNowSecs()
                val tzId = TimeZone.getDefault().id
                val bootId = clockGuard.status().bootCount.toString()

                db.withTransaction {
                    val existingEntities = db.blockDao().getAll()
                    val existingById = existingEntities.associateBy { it.id }
                    val existingBlocks = parseStoredBlocksOrThrow(existingEntities)
                    val planRaw = planImportBlocksJson(
                        existingBlocksJson = json.encodeToString(existingBlocks),
                        importJson = rawJson,
                        mode = mode.wireValue,
                        duplicateStrategy = duplicateStrategy.wireValue,
                        nowEpochSecs = nowSecs,
                        tzId = tzId,
                        bootId = bootId,
                    )
                    val plan = json.decodeFromString<ImportPlanDto>(planRaw)
                    if (!plan.preview.canApply) {
                        val details = plan.actions
                            .filter { it.kind == "reject" }
                            .joinToString("; ") { "${it.name ?: "Block"}: ${it.reason ?: "rejected"}" }
                        throw IllegalStateException("Import blocked by lock protection: $details")
                    }

                    for (action in plan.actions) {
                        when (action.kind) {
                            "create", "rename" -> {
                                val block = action.block ?: continue
                                db.blockDao().upsert(
                                    BlockEntity(
                                        id = block.id,
                                        json = json.encodeToString(block),
                                        createdAtSecs = nowSecs,
                                        updatedAtSecs = nowSecs,
                                        breakAnchorEpochSecs = if (block.settings.breaks != null) nowSecs else null,
                                        sessionStartEpochSecs = nowSecs,
                                    ),
                                )
                            }
                            "update" -> {
                                val block = action.block ?: continue
                                val existing = existingById[block.id]
                                val prevBreaks = existing?.let {
                                    json.decodeFromString<CoreBlock>(it.json).settings.breaks
                                }
                                val breakAnchor = when {
                                    block.settings.breaks == null -> null
                                    prevBreaks != block.settings.breaks || existing?.breakAnchorEpochSecs == null -> nowSecs
                                    else -> existing.breakAnchorEpochSecs
                                }
                                db.blockDao().upsert(
                                    BlockEntity(
                                        id = block.id,
                                        json = json.encodeToString(block),
                                        createdAtSecs = existing?.createdAtSecs ?: nowSecs,
                                        updatedAtSecs = nowSecs,
                                        breakAnchorEpochSecs = breakAnchor,
                                        sessionStartEpochSecs = existing?.sessionStartEpochSecs ?: nowSecs,
                                    ),
                                )
                            }
                            "delete" -> {
                                val id = action.blockId ?: continue
                                db.blockDao().deleteById(id)
                            }
                        }
                    }
                    plan.preview
                }
            }
            if (result.isSuccess) {
                bumpSyncRevision()
                persistClockAnchor()
                rescheduleReminders()
                onPolicyChanged()
            }
            result
        }
    }

    private fun blockMatchesWebUsage(settings: CoreBlockSettings, domain: String, url: String?): Boolean {
        val settingsJson = lazy { json.encodeToString(settings) }
        return FirefoxBridgeAllowanceMatcher.shouldCountWebUsageForBlock(
            mode = settings.mode,
            webRules = settings.webRules,
            domain = domain,
            url = url,
            blocksUrl = { targetUrl ->
                try {
                    blockBlocksUrl(settingsJson.value, targetUrl)
                } catch (_: Throwable) {
                    false
                }
            },
            ruleMatchesDomain = { rule, host ->
                try {
                    webRuleMatchesDomain(rule, host)
                } catch (_: Throwable) {
                    false
                }
            },
        )
    }

    /** Lists currently engaged locks for the Device Owner release escape hatch. */
    suspend fun listEngagedLocks(): List<LockEngagement> = withContext(Dispatchers.IO) {
        val bundle = loadRuntimeBundle()
        val activeScheduleIds = activeScheduleBlockIds(bundle.blocksJson, bundle.nowEpochSecs, bundle.tzId)
        bundle.managedBlocks.mapNotNull { managed ->
            val scheduleSlotActive = if (activeScheduleIds != null) {
                managed.id in activeScheduleIds
            } else {
                // Fail closed: a schedule-locked block still gates release if schedule evaluation fails.
                managed.enabled && managed.block.settings.scheduleLock
            }
            DeviceOwnerPolicyPlanner.engagedLockFor(managed, scheduleSlotActive)
        }
    }

    /** Returns enabled blocks inside an active schedule slot when exemptions are ignored; null on failure. */
    private fun activeScheduleBlockIds(blocksJson: String, nowSecs: Long, tzId: String): Set<String>? =
        try {
            evaluatePolicyActiveBlockIds(
                blocksJson = blocksJson,
                allowanceRemainingIds = emptyList(),
                onBreakIds = emptyList(),
                nowEpochSecs = nowSecs,
                tzId = tzId,
            ).toSet()
        } catch (_: Throwable) {
            null
        }

    /** Verifies proof for one engaged block lock before allowing Device Owner release. */
    suspend fun verifyBlockLockProof(blockId: String, proof: FfiProof): Result<Boolean> =
        withContext(Dispatchers.Default) {
            runCatching {
                val entity = withContext(Dispatchers.IO) { db.blockDao().getById(blockId) }
                    ?: return@runCatching false
                val block = json.decodeFromString<CoreBlock>(entity.json)
                val lockJson = json.encodeToString(block.lock)
                val clockGuard = clockGuardProvider()
                val nowSecs = clockGuard.effectiveNowSecs()
                val tzId = TimeZone.getDefault().id
                if (block.settings.scheduleLock) {
                    val activeSchedule = activeScheduleBlockIds(json.encodeToString(listOf(block)), nowSecs, tzId)
                    if (activeSchedule == null || activeSchedule.isNotEmpty()) {
                        return@runCatching false
                    }
                }
                val bootId = clockGuard.status().bootCount.toString()
                if (!isLockEngaged(lockJson, nowSecs, tzId, bootId)) {
                    return@runCatching true
                }
                verifyLockProof(lockJson, proof)
            }
        }

    /** Collects Android package names currently blocked by active, non-exempt rules. */
    suspend fun collectActiveBlockedAndroidPackages(): Set<String> = withContext(Dispatchers.IO) {
        val bundle = loadRuntimeBundle()
        val result = mutableSetOf<String>()
        for (block in bundle.managedBlocks) {
            if (!block.activeNow) continue
            for (rule in block.block.settings.appRules) {
                if (rule.startsWith(app.bastion.mobile.core.ANDROID_APP_RULE_PREFIX)) {
                    result.add(rule.removePrefix(app.bastion.mobile.core.ANDROID_APP_RULE_PREFIX))
                }
            }
        }
        result
    }

    /** Synchronizes opt-in Device Owner policies and tracked suspended packages. */
    suspend fun syncDeviceOwnerPolicies(
        clearPreviousWhenInactive: Boolean = true,
    ): DeviceOwnerApplyResult = deviceOwnerMutex.withLock {
        withContext(Dispatchers.IO) {
            val backend = DeviceOwnerBackendFactory.get()
            if (!backend.flavorSupported || !backend.isDeviceOwnerActive(context)) {
                return@withContext DeviceOwnerApplyResult(
                    applied = false,
                    activeDeviceOwner = false,
                    suspendedPackages = emptySet(),
                    errors = emptyList(),
                )
            }
            val prefs = getPreferences()
            val blocked = collectActiveBlockedAndroidPackages()
            val home = SafeRecovery.resolveHomePackages(context)
            val result = backend.applyPolicies(
                context = context,
                prefs = prefs,
                blockedPackages = blocked,
                homePackages = home,
                clearPreviousWhenInactive = clearPreviousWhenInactive,
            )
            if (result.applied) {
                val nextCsv = DeviceOwnerPolicyPlanner.formatCsvPackages(result.suspendedPackages)
                prefsMutex.withLock {
                    val latest = db.preferencesDao().get() ?: AppPreferencesEntity()
                    if (nextCsv != latest.deviceOwnerSuspendedPackagesCsv) {
                        db.preferencesDao().upsert(latest.copy(singletonId = 1, deviceOwnerSuspendedPackagesCsv = nextCsv))
                    }
                }
            }
            result
        }
    }

    /** Updates Device Owner preferences and immediately applies them through the guarded backend. */
    suspend fun updateDeviceOwnerPreferences(
        transform: (AppPreferencesEntity) -> AppPreferencesEntity,
    ): DeviceOwnerApplyResult {
        prefsMutex.withLock {
            withContext(Dispatchers.IO) {
                val current = db.preferencesDao().get() ?: AppPreferencesEntity()
                val next = transform(current).copy(singletonId = 1)
                db.preferencesDao().upsert(next)
            }
        }
        return syncDeviceOwnerPolicies(clearPreviousWhenInactive = true)
    }

    /** Releases Device Owner ownership through the lock-gated safe-rollback escape hatch. */
    suspend fun releaseDeviceOwner(
        verifiedLockIds: Set<String>,
        userConfirmedRelease: Boolean,
    ): DeviceOwnerReleaseResult = deviceOwnerMutex.withLock {
        withContext(Dispatchers.IO) {
            val backend = DeviceOwnerBackendFactory.get()
            val prefs = getPreferences()
            val engaged = listEngagedLocks()
            val blocked = collectActiveBlockedAndroidPackages()
            val result = backend.releaseDeviceOwner(
                context = context,
                prefs = prefs,
                engagedLocks = engaged,
                verifiedLockIds = verifiedLockIds,
                userConfirmedRelease = userConfirmedRelease,
                blockedPackages = blocked,
            )
            if (result is DeviceOwnerReleaseResult.Released) {
                prefsMutex.withLock {
                    val latest = db.preferencesDao().get() ?: AppPreferencesEntity()
                    db.preferencesDao().upsert(
                        latest.copy(
                            singletonId = 1,
                            deviceOwnerOptInEnabled = false,
                            deviceOwnerBlockUninstall = false,
                            deviceOwnerDisallowUninstallApps = false,
                            deviceOwnerDisallowSafeBoot = false,
                            deviceOwnerDisallowConfigDateTime = false,
                            deviceOwnerSuspendBlockedApps = false,
                            deviceOwnerAlwaysOnVpnLockdown = false,
                            deviceOwnerLockTaskEnabled = false,
                            deviceOwnerSuspendedPackagesCsv = "",
                        ),
                    )
                }
            }
            result
        }
    }

    private suspend fun bumpSyncRevision() = withContext(Dispatchers.IO) {
        prefsMutex.withLock {
            val current = db.preferencesDao().get() ?: AppPreferencesEntity()
            db.preferencesDao().upsert(current.copy(singletonId = 1, syncLocalRevision = current.syncLocalRevision + 1L))
        }
    }

    private fun blockTargets(settings: CoreBlockSettings): Set<String> = settings.appRules.toSet()
}
