package app.bastion.mobile.core

/**
 * Splits website rules typed into one field the same way the desktop editor does:
 * commas, semicolons and newlines separate rules, and whitespace separates entries
 * except inside `keyword:` phrases.
 */
fun splitWebRuleEntries(raw: String): List<String> {
    val entries = mutableListOf<String>()
    for (segment in raw.split(',', ';', '\n')) {
        val trimmed = segment.trim()
        if (trimmed.isEmpty()) continue
        val isKeyword = trimmed.startsWith("keyword:", ignoreCase = true)
        if (!isKeyword && trimmed.any { isAsciiWhitespace(it) }) {
            entries += trimmed.split(ASCII_WHITESPACE).filter { it.isNotEmpty() }
        } else {
            entries += trimmed
        }
    }
    return entries
}

private val ASCII_WHITESPACE = Regex("[\\t\\n\\u000B\\f\\r ]+")

private fun isAsciiWhitespace(ch: Char): Boolean =
    ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\u000B' || ch == '\u000C'
