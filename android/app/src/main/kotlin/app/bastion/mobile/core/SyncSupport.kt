package app.bastion.mobile.core

/** Pure helpers for opt-in LAN sync validation and plain-English status copy. */
object SyncSupport {
    const val PAIRING_URI_PREFIX = "bastion-sync://v1?"
    const val DEFAULT_PORT = 45821

    fun validateEndpoint(raw: String): Result<String> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("Enter a host:port address."))
        }
        if (trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('@')) {
            return Result.failure(IllegalArgumentException("Use a plain host:port address with no URL scheme or path."))
        }
        val (host, portText) = if (trimmed.startsWith('[')) {
            val idx = trimmed.indexOf("]:")
            if (idx <= 1) {
                return Result.failure(IllegalArgumentException("IPv6 addresses must use [addr]:port."))
            }
            trimmed.substring(1, idx) to trimmed.substring(idx + 2)
        } else {
            val idx = trimmed.lastIndexOf(':')
            if (idx <= 0) {
                return Result.failure(IllegalArgumentException("Include a port number (for example 192.168.1.10:$DEFAULT_PORT)."))
            }
            trimmed.substring(0, idx) to trimmed.substring(idx + 1)
        }
        if (host.isBlank()) {
            return Result.failure(IllegalArgumentException("Host name or IP address must not be empty."))
        }
        val port = portText.toIntOrNull()
        if (port == null || port !in 1..65535) {
            return Result.failure(IllegalArgumentException("Port must be between 1 and 65535."))
        }
        return Result.success(trimmed)
    }

    fun looksLikePairingPayload(raw: String): Boolean {
        val trimmed = raw.trim()
        return trimmed.startsWith(PAIRING_URI_PREFIX) || (trimmed.startsWith('{') && trimmed.endsWith('}'))
    }

    fun formatSyncSummary(
        peerName: String,
        sas: String,
        created: Int,
        updated: Int,
        preservedLocks: Int,
    ): String {
        val parts = mutableListOf<String>()
        if (created > 0) parts.add("$created created")
        if (updated > 0) parts.add("$updated updated")
        if (preservedLocks > 0) parts.add("${pluralize(preservedLocks, "lock")} kept")
        val detail = if (parts.isEmpty()) "already up to date" else parts.joinToString(", ")
        return "Synced with $peerName (code $sas): $detail."
    }

    fun formatErrorMessage(error: Throwable): String {
        val raw = error.message?.trim().orEmpty()
        return if (raw.isEmpty()) "Sync failed." else sentenceCaseMessage(raw)
    }
}
