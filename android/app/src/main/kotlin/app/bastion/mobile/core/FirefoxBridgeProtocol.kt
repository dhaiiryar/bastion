package app.bastion.mobile.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** Immutable runtime configuration snapshot read by [app.bastion.mobile.service.FirefoxBridgeServer]. */
data class FirefoxBridgeConfig(
    val enabled: Boolean,
    val port: Int,
    val tokenHashHex: String?,
    val pairedOrigin: String?,
)

sealed interface BridgePairResult {
    data class Paired(val origin: String) : BridgePairResult
    data class OriginMismatch(val message: String) : BridgePairResult
}

/** Allowance entry shaped to match `extension/src/types.ts` `AllowanceStatus`. */
@Serializable
data class BridgeAllowanceStatus(
    @SerialName("block_id") val blockId: String,
    @SerialName("block_name") val blockName: String,
    val date: String,
    @SerialName("daily_limit_secs") val dailyLimitSecs: Long,
    @SerialName("used_secs") val usedSecs: Long,
    @SerialName("remaining_secs") val remainingSecs: Long,
    val exhausted: Boolean,
    @SerialName("count_background") val countBackground: Boolean = false,
)

@Serializable
data class BridgePairResponse(
    val ok: Boolean,
    @SerialName("paired_origin") val pairedOrigin: String,
    @SerialName("bridge_version") val bridgeVersion: String,
    @SerialName("active_web_blocks") val activeWebBlocks: Boolean,
    @SerialName("active_block_count") val activeBlockCount: Int,
    @SerialName("locked_block_count") val lockedBlockCount: Int,
    @SerialName("server_time") val serverTime: String,
    @SerialName("next_heartbeat_secs") val nextHeartbeatSecs: Int,
)

@Serializable
data class BridgeHeartbeatRequest(
    val browser: String? = null,
    @SerialName("extension_version") val extensionVersion: String? = null,
    @SerialName("profile_id") val profileId: String? = null,
)

@Serializable
data class BridgeHeartbeatResponse(
    val type: String = "heartbeat_ack",
    @SerialName("server_time") val serverTime: String,
    @SerialName("active_web_blocks") val activeWebBlocks: Boolean,
    @SerialName("next_heartbeat_secs") val nextHeartbeatSecs: Int,
    @SerialName("background_allowance_tracking") val backgroundAllowanceTracking: Boolean = false,
    @SerialName("bridge_version") val bridgeVersion: String = FirefoxBridgeSecurity.BRIDGE_VERSION,
    @SerialName("vpn_running") val vpnRunning: Boolean = false,
    @SerialName("accessibility_active") val accessibilityActive: Boolean = false,
)

@Serializable
data class BridgeStatusResponse(
    val type: String = "status",
    @SerialName("daemon_version") val daemonVersion: String,
    @SerialName("bridge_version") val bridgeVersion: String = FirefoxBridgeSecurity.BRIDGE_VERSION,
    @SerialName("active_web_blocks") val activeWebBlocks: Boolean,
    @SerialName("active_block_count") val activeBlockCount: Int,
    @SerialName("locked_block_count") val lockedBlockCount: Int,
    @SerialName("vpn_running") val vpnRunning: Boolean,
    @SerialName("accessibility_active") val accessibilityActive: Boolean,
    @SerialName("server_time") val serverTime: String,
    @SerialName("next_heartbeat_secs") val nextHeartbeatSecs: Int = FirefoxBridgeSecurity.DEFAULT_NEXT_HEARTBEAT_SECS,
    val allowances: List<BridgeAllowanceStatus> = emptyList(),
)

@Serializable
data class BridgeAllowancesResponse(
    val type: String = "allowances",
    val allowances: List<BridgeAllowanceStatus> = emptyList(),
)

@Serializable
data class BridgeCheckUrlRequest(
    val url: String = "",
)

@Serializable
data class BridgeCheckUrlResponse(
    val type: String = "url_check",
    val url: String,
    val blocked: Boolean,
    @SerialName("matched_blocks") val matchedBlocks: List<String>,
    @SerialName("matched_block_names") val matchedBlockNames: List<String>,
    @SerialName("allowance_remaining_secs") val allowanceRemainingSecs: Long? = null,
)

@Serializable
data class BridgeReportUsageRequest(
    val domain: String = "",
    @SerialName("duration_secs") val durationSecs: Int = 0,
    val url: String? = null,
    val background: Boolean = false,
)

@Serializable
data class BridgeUsageAckResponse(
    val type: String = "usage_ack",
    @SerialName("recorded_secs") val recordedSecs: Int,
    @SerialName("triggered_blocks") val triggeredBlocks: List<String>,
    @SerialName("allowance_remaining_secs") val allowanceRemainingSecs: Long? = null,
)

@Serializable
data class BridgeErrorResponse(
    val type: String = "error",
    val code: String,
    val message: String,
    val id: Long? = null,
)

@Serializable
data class BridgeWsRequest(
    val id: Long = 0L,
    val type: String = "",
    val token: String? = null,
    val browser: String? = null,
    @SerialName("extension_version") val extensionVersion: String? = null,
    @SerialName("profile_id") val profileId: String? = null,
    val url: String? = null,
    val domain: String? = null,
    @SerialName("duration_secs") val durationSecs: Int? = null,
    val background: Boolean? = null,
)

@Serializable
data class BridgeWsAuthAck(
    val id: Long,
    val type: String = "auth_ack",
    val ok: Boolean = true,
    @SerialName("paired_origin") val pairedOrigin: String,
)

/** Synchronous callback interface bridging [app.bastion.mobile.service.FirefoxBridgeServer] to Room/UniFFI. */
interface FirefoxBridgeDelegate {
    fun currentConfig(): FirefoxBridgeConfig
    fun pairOrigin(origin: String): BridgePairResult
    fun onHeartbeat(request: BridgeHeartbeatRequest): BridgeHeartbeatResponse
    fun onGetStatus(): BridgeStatusResponse
    fun onGetAllowances(): BridgeAllowancesResponse
    fun onCheckUrl(url: String): BridgeCheckUrlResponse
    fun onReportUsage(request: BridgeReportUsageRequest): BridgeUsageAckResponse
}
