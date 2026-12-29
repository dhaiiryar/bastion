package app.bastion.mobile.core

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** Pure helpers for SAF export/import stream reading and preview formatting. */
object ExportImportSupport {
    private fun formatByteLimit(maxBytes: Int): String = when {
        maxBytes > 0 && maxBytes % (1024 * 1024) == 0 -> "${maxBytes / (1024 * 1024)} MiB"
        maxBytes > 1024 && maxBytes % 1024 == 0 -> "${maxBytes / 1024} KiB"
        else -> "$maxBytes bytes"
    }

    /** Reads up to [maxBytes] strict UTF-8 bytes from [stream], failing clearly if larger or invalid. */
    fun readBoundedUtf8(stream: InputStream, maxBytes: Int = MAX_IMPORT_JSON_BYTES): Result<String> = runCatching {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val read = stream.read(buf)
            if (read <= 0) break
            total += read
            if (total > maxBytes) {
                throw IllegalArgumentException("Export file exceeds the ${formatByteLimit(maxBytes)} size limit.")
            }
            out.write(buf, 0, read)
        }
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        try {
            decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString()
        } catch (err: CharacterCodingException) {
            throw IllegalArgumentException("Export file is not valid UTF-8.", err)
        }
    }

    fun actionLabel(action: String): String = when (action) {
        "create" -> "Create"
        "update" -> "Update"
        "rename" -> "Keep both"
        "skip" -> "Skip"
        "delete" -> "Delete"
        "reject" -> "Blocked"
        else -> action.replaceFirstChar { it.uppercase() }
    }

    fun formatPreviewCounts(preview: ImportPreview): String {
        val parts = mutableListOf<String>()
        if (preview.createCount > 0) parts.add("${preview.createCount} create")
        if (preview.updateCount > 0) parts.add("${preview.updateCount} update")
        if (preview.renameCount > 0) parts.add("${preview.renameCount} keep both")
        if (preview.skipCount > 0) parts.add("${preview.skipCount} skip")
        if (preview.deleteCount > 0) parts.add("${preview.deleteCount} delete")
        if (preview.rejectedCount > 0) parts.add("${preview.rejectedCount} blocked")
        return if (parts.isEmpty()) "No block changes" else parts.joinToString(" · ")
    }

    fun formatAppliedSummary(preview: ImportPreview): String {
        val changed = preview.createCount + preview.updateCount + preview.renameCount + preview.deleteCount
        return if (changed == 0 && preview.skipCount > 0) {
            "No changes applied (${pluralize(preview.skipCount, "block")} skipped)."
        } else {
            "Imported: ${formatPreviewCounts(preview)}."
        }
    }

    fun formatErrorMessage(error: Throwable): String {
        val raw = error.message?.trim().orEmpty()
        return if (raw.isEmpty()) "Could not read export file." else sentenceCaseMessage(raw)
    }
}
