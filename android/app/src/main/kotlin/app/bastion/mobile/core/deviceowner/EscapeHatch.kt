package app.bastion.mobile.core.deviceowner

/** Snapshot of one block's lock state evaluated by the Device Owner release escape hatch. */
data class LockEngagement(
    val blockId: String,
    val blockName: String,
    val lockKind: String,
    val engaged: Boolean,
    val lockLength: Int? = null,
)

/** Inputs required to decide whether releasing Device Owner ownership is permitted. */
data class EscapeHatchRequest(
    val flavorSupported: Boolean,
    val isDeviceOwner: Boolean,
    val engagedLocks: List<LockEngagement>,
    val verifiedLockIds: Set<String>,
    val userConfirmedRelease: Boolean,
)

sealed interface EscapeHatchDecision {
    data class Unavailable(val reason: String) : EscapeHatchDecision
    data class Locked(
        val unverifiedLocks: List<LockEngagement>,
        val reason: String,
    ) : EscapeHatchDecision
    data object ConfirmationRequired : EscapeHatchDecision
    data object Allowed : EscapeHatchDecision
}

/** Pure state machine guaranteeing Device Owner release cannot bypass active commitment locks. */
object EscapeHatchEvaluator {
    fun evaluate(request: EscapeHatchRequest): EscapeHatchDecision {
        if (!request.flavorSupported) {
            return EscapeHatchDecision.Unavailable(
                "This build flavor does not include Device Owner support.",
            )
        }
        if (!request.isDeviceOwner) {
            return EscapeHatchDecision.Unavailable(
                "Bastion is not currently active as Device Owner.",
            )
        }
        val activeLocks = request.engagedLocks
            .filter { it.engaged }
            .distinctBy { it.blockId }
        val unverified = activeLocks.filter { lock ->
            lock.blockId.isBlank() || lock.blockId !in request.verifiedLockIds
        }
        if (unverified.isNotEmpty()) {
            val names = unverified.joinToString(", ") { it.blockName.ifBlank { it.blockId } }
            return EscapeHatchDecision.Locked(
                unverifiedLocks = unverified,
                reason = "Verify or wait for active lock(s) to expire before releasing Device Owner: $names.",
            )
        }
        if (!request.userConfirmedRelease) {
            return EscapeHatchDecision.ConfirmationRequired
        }
        return EscapeHatchDecision.Allowed
    }
}
