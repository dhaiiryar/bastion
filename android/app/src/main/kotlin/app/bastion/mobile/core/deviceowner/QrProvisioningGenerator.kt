package app.bastion.mobile.core.deviceowner

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.InputStream
import java.net.URI
import java.security.MessageDigest
import java.util.Base64

/** Configuration for generating an Android 15/16 Device Owner QR provisioning JSON payload. */
data class QrProvisioningConfig(
    val downloadUrl: String,
    val checksumBase64Url: String,
    val componentName: String = DeviceOwnerConstants.COMPONENT_NAME,
    val leaveAllSystemAppsEnabled: Boolean = true,
    val skipEncryption: Boolean = false,
    val wifiSsid: String? = null,
    val wifiPassword: String? = null,
    val wifiSecurityType: String? = null,
    val optInOnProvision: Boolean = false,
    val adminExtras: Map<String, String> = emptyMap(),
)

/**
 * Generates Android Enterprise QR provisioning payloads with unpadded base64url SHA-256 checksums
 * matching ManagedProvisioning's `EXTRA_PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM` format.
 */
object QrProvisioningGenerator {
    private const val KEY_COMPONENT_NAME =
        "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"
    private const val KEY_DOWNLOAD_LOCATION =
        "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION"
    private const val KEY_PACKAGE_CHECKSUM =
        "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM"
    private const val KEY_LEAVE_ALL_SYSTEM_APPS =
        "android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED"
    private const val KEY_SKIP_ENCRYPTION =
        "android.app.extra.PROVISIONING_SKIP_ENCRYPTION"
    private const val KEY_WIFI_SSID =
        "android.app.extra.PROVISIONING_WIFI_SSID"
    private const val KEY_WIFI_PASSWORD =
        "android.app.extra.PROVISIONING_WIFI_PASSWORD"
    private const val KEY_WIFI_SECURITY_TYPE =
        "android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE"
    private const val KEY_ADMIN_EXTRAS =
        "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"

    private val unpaddedBase64UrlSha256Regex = Regex("^[A-Za-z0-9_-]{43}$")
    private val allowedWifiSecurityTypes = setOf("WPA", "WEP", "NONE", "EAP")
    private val prettyJson = Json { prettyPrint = true }

    fun computeSha256Base64Url(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    fun computeSha256Base64Url(input: InputStream): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            md.update(buffer, 0, read)
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(md.digest())
    }

    fun isValidUnpaddedBase64UrlSha256(value: String): Boolean {
        if (!unpaddedBase64UrlSha256Regex.matches(value)) return false
        return try {
            Base64.getUrlDecoder().decode(value).size == 32
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    fun validateDownloadUrl(rawUrl: String): Result<String> {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("APK download URL is required."))
        }
        if (trimmed.any { it.isWhitespace() }) {
            return Result.failure(IllegalArgumentException("APK download URL must not contain whitespace."))
        }
        val uri = try {
            URI(trimmed)
        } catch (err: Exception) {
            return Result.failure(IllegalArgumentException("APK download URL is not a valid URI.", err))
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) {
            return Result.failure(IllegalArgumentException("APK download URL must use https://."))
        }
        if (uri.host.isNullOrBlank()) {
            return Result.failure(IllegalArgumentException("APK download URL must include a host."))
        }
        // Android ManagedProvisioning rejects URLs with inline user:pass@ credentials.
        if (!uri.rawUserInfo.isNullOrEmpty()) {
            return Result.failure(
                IllegalArgumentException("APK download URL must not embed credentials."),
            )
        }
        return Result.success(trimmed)
    }

    fun validateComponentName(componentName: String): Result<String> {
        val trimmed = componentName.trim()
        val parts = trimmed.split('/')
        if (parts.size != 2 || parts[0].isBlank() || parts[1].isBlank() || trimmed.any { it.isWhitespace() }) {
            return Result.failure(
                IllegalArgumentException("Component name must be in package/receiver format."),
            )
        }
        return Result.success(trimmed)
    }

    fun generateJson(config: QrProvisioningConfig, pretty: Boolean = true): Result<String> {
        val url = validateDownloadUrl(config.downloadUrl).getOrElse { return Result.failure(it) }
        val component = validateComponentName(config.componentName).getOrElse { return Result.failure(it) }
        val checksum = config.checksumBase64Url.trim()
        if (!isValidUnpaddedBase64UrlSha256(checksum)) {
            return Result.failure(
                IllegalArgumentException(
                    "Checksum must be an unpadded base64url-encoded SHA-256 digest (43 characters).",
                ),
            )
        }

        val wifiSsid = config.wifiSsid?.trim()?.takeIf { it.isNotEmpty() }
        val wifiSecurity = config.wifiSecurityType?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
        if (wifiSecurity != null && wifiSecurity !in allowedWifiSecurityTypes) {
            return Result.failure(
                IllegalArgumentException("Wi-Fi security type must be one of: ${allowedWifiSecurityTypes.joinToString(", ")}."),
            )
        }

        val extras = linkedMapOf<String, String>()
        if (config.optInOnProvision) {
            extras[DeviceOwnerConstants.EXTRA_ADMIN_OPT_IN] = "true"
        }
        for ((k, v) in config.adminExtras) {
            if (k.isNotBlank()) extras[k.trim()] = v
        }

        val payload = buildJsonObject {
            put(KEY_COMPONENT_NAME, component)
            put(KEY_DOWNLOAD_LOCATION, url)
            put(KEY_PACKAGE_CHECKSUM, checksum)
            put(KEY_LEAVE_ALL_SYSTEM_APPS, config.leaveAllSystemAppsEnabled)
            if (config.skipEncryption) {
                put(KEY_SKIP_ENCRYPTION, true)
            }
            if (wifiSsid != null) {
                put(KEY_WIFI_SSID, wifiSsid)
                config.wifiPassword?.takeIf { it.isNotEmpty() }?.let { put(KEY_WIFI_PASSWORD, it) }
                wifiSecurity?.let { put(KEY_WIFI_SECURITY_TYPE, it) }
            }
            if (extras.isNotEmpty()) {
                put(
                    KEY_ADMIN_EXTRAS,
                    buildJsonObject {
                        for ((k, v) in extras) {
                            put(k, v)
                        }
                    },
                )
            }
        }

        val jsonText = if (pretty) prettyJson.encodeToString(payload) else payload.toString()
        return Result.success(jsonText)
    }

    fun adbSetDeviceOwnerCommand(componentName: String = DeviceOwnerConstants.COMPONENT_NAME): String =
        "adb shell dpm set-device-owner ${componentName.trim()}"
}
