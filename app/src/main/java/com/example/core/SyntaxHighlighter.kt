package com.example.core

import android.graphics.Typeface
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import androidx.annotation.ColorInt
import androidx.annotation.DrawableRes
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import com.example.R

/**
 * Shared semantic syntax highlighter & protocol color resolver using the dark terminal palette:
 * - JSON keys / offsets: Terminal Cyan (#22D3EE, bold)
 * - Strings: Phosphor Emerald (#00E676)
 * - Numbers: Amber (#FFB020)
 * - Booleans: Bright Cyan (#67E8F9, bold)
 * - null / punctuation: Muted Slate (#5C7685) / Secondary (#91AAB8)
 * - Protocol tags: TCP -> Emerald, UDP/QUIC -> Amber, TLS/HTTP/WS/DNS -> Cyan
 */
object SyntaxHighlighter {

    @ColorInt const val COLOR_KEY = 0xFF22D3EE.toInt()
    @ColorInt const val COLOR_STRING = 0xFF00E676.toInt()
    @ColorInt const val COLOR_NUMBER = 0xFFFFB020.toInt()
    @ColorInt const val COLOR_BOOL = 0xFF67E8F9.toInt()
    @ColorInt const val COLOR_NULL = 0xFF5C7685.toInt()
    @ColorInt const val COLOR_PUNCT = 0xFF91AAB8.toInt()
    @ColorInt const val COLOR_TEXT = 0xFFE8F4F8.toInt()
    @ColorInt const val COLOR_RED = 0xFFFF4D6D.toInt()
    @ColorInt const val COLOR_MUTED_GOLD = 0xFF91AAB8.toInt()

    val COMPOSE_KEY = Color(0xFF22D3EE)
    val COMPOSE_STRING = Color(0xFF00E676)
    val COMPOSE_NUMBER = Color(0xFFFFB020)
    val COMPOSE_BOOL = Color(0xFF67E8F9)
    val COMPOSE_NULL = Color(0xFF5C7685)
    val COMPOSE_PUNCT = Color(0xFF91AAB8)
    val COMPOSE_TEXT = Color(0xFFE8F4F8)
    val COMPOSE_RED = Color(0xFFFF4D6D)
    val COMPOSE_MUTED_GOLD = Color(0xFF91AAB8)

    private const val MAX_HIGHLIGHT_CHARS = 16_000
    const val DEFAULT_MAX_DISPLAY_CHARS = 48_000

    /**
     * Replaces NUL and non-printable ASCII control characters (except \n, \r, \t) with '·'
     * so binary payloads never appear completely blank in Android TextView or Compose Text,
     * and caps output length with an explicit truncation note.
     */
    fun sanitizeDisplayText(raw: String, maxChars: Int = DEFAULT_MAX_DISPLAY_CHARS): String {
        if (raw.isEmpty()) return ""
        val cap = maxChars.coerceAtLeast(64)
        val truncated = raw.length > cap
        val limit = if (truncated) cap else raw.length
        val out = StringBuilder(limit + if (truncated) 48 else 0)
        for (i in 0 until limit) {
            val c = raw[i]
            val code = c.code
            if (code == 0 || (code < 0x20 && c != '\n' && c != '\r' && c != '\t') || code == 0x7F || code in 0x80..0x9F) {
                out.append('·')
            } else {
                out.append(c)
            }
        }
        if (truncated) {
            out.append("\n… [truncated ")
            out.append(raw.length - cap)
            out.append(" chars — use Copy for full payload]")
        }
        return out.toString()
    }

    /**
     * Returns true when [text] contains at least one readable non-whitespace character
     * (excluding replacement dots '·' and U+FFFD).
     */
    fun hasPrintableContent(text: String): Boolean {
        for (i in 0 until text.length.coerceAtMost(4096)) {
            val c = text[i]
            if (c != '·' && c != '\uFFFD' && !c.isWhitespace() && c.code >= 0x21 && c.code != 0x7F) {
                return true
            }
        }
        return false
    }

    @ColorInt
    fun protocolColorInt(protocol: String, portHintA: Int = 0, portHintB: Int = 0): Int {
        val upper = protocol.uppercase()
        return when {
            upper == "TLS" || upper == "HTTP" || upper == "WS" -> COLOR_KEY
            upper == "DNS" -> COLOR_BOOL
            upper.startsWith("UDP") || upper == "QUIC" -> COLOR_NUMBER
            upper.startsWith("TCP") -> COLOR_STRING
            portHintA == 443 || portHintB == 443 || portHintA == 80 || portHintB == 80 -> COLOR_KEY
            else -> COLOR_PUNCT
        }
    }

    fun protocolColorCompose(protocol: String, portHintA: Int = 0, portHintB: Int = 0): Color {
        val upper = protocol.uppercase()
        return when {
            upper == "TLS" || upper == "HTTP" || upper == "WS" -> COMPOSE_KEY
            upper == "DNS" -> COMPOSE_BOOL
            upper.startsWith("UDP") || upper == "QUIC" -> COMPOSE_NUMBER
            upper.startsWith("TCP") -> COMPOSE_STRING
            portHintA == 443 || portHintB == 443 || portHintA == 80 || portHintB == 80 -> COMPOSE_KEY
            else -> COMPOSE_PUNCT
        }
    }

    @DrawableRes
    fun protocolBadgeDrawable(protocol: String): Int {
        val upper = protocol.uppercase()
        return when {
            upper == "TLS" || upper == "HTTP" || upper == "WS" || upper == "DNS" -> R.drawable.bg_hud_btn_cyan
            upper.startsWith("UDP") || upper == "QUIC" -> R.drawable.bg_hud_btn_amber
            upper.startsWith("TCP") -> R.drawable.bg_hud_btn_green
            else -> R.drawable.bg_hud_btn_dark
        }
    }

    @ColorInt
    fun magicCategoryColorInt(category: MagicCategory?): Int = when (category) {
        MagicCategory.LOGIN,
        MagicCategory.SKILL,
        MagicCategory.MOVE,
        MagicCategory.CLAN,
        MagicCategory.PET,
        MagicCategory.HTTP_API -> COLOR_KEY
        MagicCategory.TEAM -> COLOR_STRING
        MagicCategory.INVITE -> COLOR_BOOL
        MagicCategory.MATCH,
        MagicCategory.ROOM,
        MagicCategory.REWARD -> COLOR_NUMBER
        MagicCategory.COMBAT,
        MagicCategory.ANTI_CHEAT -> COLOR_RED
        MagicCategory.OTHER,
        null -> COLOR_MUTED_GOLD
    }

    fun magicCategoryColorCompose(category: MagicCategory?): Color = when (category) {
        MagicCategory.LOGIN,
        MagicCategory.SKILL,
        MagicCategory.MOVE,
        MagicCategory.CLAN,
        MagicCategory.PET,
        MagicCategory.HTTP_API -> COMPOSE_KEY
        MagicCategory.TEAM -> COMPOSE_STRING
        MagicCategory.INVITE -> COMPOSE_BOOL
        MagicCategory.MATCH,
        MagicCategory.ROOM,
        MagicCategory.REWARD -> COMPOSE_NUMBER
        MagicCategory.COMBAT,
        MagicCategory.ANTI_CHEAT -> COMPOSE_RED
        MagicCategory.OTHER,
        null -> COMPOSE_MUTED_GOLD
    }

    @DrawableRes
    fun magicCategoryBadgeDrawable(category: MagicCategory?): Int = when (category) {
        MagicCategory.TEAM -> R.drawable.bg_hud_btn_green
        MagicCategory.MATCH,
        MagicCategory.ROOM,
        MagicCategory.REWARD -> R.drawable.bg_hud_btn_amber
        MagicCategory.COMBAT,
        MagicCategory.ANTI_CHEAT -> R.drawable.bg_hud_btn_red
        MagicCategory.LOGIN,
        MagicCategory.INVITE,
        MagicCategory.SKILL,
        MagicCategory.MOVE,
        MagicCategory.CLAN,
        MagicCategory.PET,
        MagicCategory.HTTP_API -> R.drawable.bg_hud_btn_cyan
        MagicCategory.OTHER,
        null -> R.drawable.bg_hud_btn_dark
    }

    fun highlightJsonSpannable(source: String): CharSequence {
        if (source.isEmpty()) return source
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        val sb = SpannableStringBuilder(source)
        tokenizeJson(source, limit) { start, end, colorInt, bold ->
            sb.setSpan(ForegroundColorSpan(colorInt), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (bold) {
                sb.setSpan(StyleSpan(Typeface.BOLD), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
        }
        return sb
    }

    fun highlightJsonAnnotated(source: String): AnnotatedString {
        if (source.isEmpty()) return AnnotatedString("")
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        return buildAnnotatedString {
            append(source)
            tokenizeJson(source, limit) { start, end, colorInt, bold ->
                addStyle(
                    SpanStyle(
                        color = Color(colorInt),
                        fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal
                    ),
                    start,
                    end
                )
            }
        }
    }

    fun highlightHexSpannable(source: String): CharSequence {
        if (source.isEmpty()) return source
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        val sb = SpannableStringBuilder(source)
        tokenizeHex(source, limit) { start, end, colorInt, bold ->
            sb.setSpan(ForegroundColorSpan(colorInt), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (bold) {
                sb.setSpan(StyleSpan(Typeface.BOLD), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
        }
        return sb
    }

    fun highlightHexAnnotated(source: String): AnnotatedString {
        if (source.isEmpty()) return AnnotatedString("")
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        return buildAnnotatedString {
            append(source)
            tokenizeHex(source, limit) { start, end, colorInt, bold ->
                addStyle(
                    SpanStyle(
                        color = Color(colorInt),
                        fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal
                    ),
                    start,
                    end
                )
            }
        }
    }

    fun highlightKeyValueSpannable(source: String): CharSequence {
        if (source.isEmpty()) return source
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        val sb = SpannableStringBuilder(source)
        tokenizeKeyValue(source, limit) { start, end, colorInt, bold ->
            sb.setSpan(ForegroundColorSpan(colorInt), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (bold) {
                sb.setSpan(StyleSpan(Typeface.BOLD), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
        }
        return sb
    }

    fun highlightKeyValueAnnotated(source: String): AnnotatedString {
        if (source.isEmpty()) return AnnotatedString("")
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        return buildAnnotatedString {
            append(source)
            tokenizeKeyValue(source, limit) { start, end, colorInt, bold ->
                addStyle(
                    SpanStyle(
                        color = Color(colorInt),
                        fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal
                    ),
                    start,
                    end
                )
            }
        }
    }

    /**
     * Highlights mixed multi-decode blocks ([JSON PRETTY], [URL DECODED], [BASE64]).
     */
    fun highlightMultiSpannable(source: String): CharSequence {
        if (source.isEmpty()) return source
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        val sb = SpannableStringBuilder(source)
        tokenizeMulti(source, limit) { start, end, colorInt, bold ->
            sb.setSpan(ForegroundColorSpan(colorInt), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (bold) {
                sb.setSpan(StyleSpan(Typeface.BOLD), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
        }
        return sb
    }

    fun highlightMultiAnnotated(source: String): AnnotatedString {
        if (source.isEmpty()) return AnnotatedString("")
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        return buildAnnotatedString {
            append(source)
            tokenizeMulti(source, limit) { start, end, colorInt, bold ->
                addStyle(
                    SpanStyle(
                        color = Color(colorInt),
                        fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal
                    ),
                    start,
                    end
                )
            }
        }
    }

    fun highlightStreamSpannable(source: String): CharSequence {
        if (source.isEmpty()) return source
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        val sb = SpannableStringBuilder(source)
        tokenizeStream(source, limit) { start, end, colorInt, bold ->
            sb.setSpan(ForegroundColorSpan(colorInt), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (bold) sb.setSpan(StyleSpan(Typeface.BOLD), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        return sb
    }

    fun highlightStreamAnnotated(source: String): AnnotatedString {
        if (source.isEmpty()) return AnnotatedString("")
        val limit = source.length.coerceAtMost(MAX_HIGHLIGHT_CHARS)
        return buildAnnotatedString {
            append(source)
            tokenizeStream(source, limit) { start, end, colorInt, bold ->
                addStyle(
                    SpanStyle(
                        color = Color(colorInt),
                        fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal
                    ),
                    start,
                    end
                )
            }
        }
    }

    private inline fun tokenizeStream(
        s: String,
        limit: Int,
        emit: (start: Int, end: Int, colorInt: Int, bold: Boolean) -> Unit
    ) {
        var lineStart = 0
        var activeColor = COLOR_TEXT
        while (lineStart < limit) {
            val nl = s.indexOf('\n', lineStart).let { if (it < 0 || it > limit) limit else it }
            val line = s.substring(lineStart, nl)
            when {
                line.startsWith(">>> OUT") -> {
                    activeColor = COLOR_TEXT
                    emit(lineStart, nl, COLOR_STRING, true)
                }
                line.startsWith("<<< IN") -> {
                    activeColor = COLOR_BOOL
                    emit(lineStart, nl, COLOR_KEY, true)
                }
                line.startsWith("STREAM ") -> emit(lineStart, nl, COLOR_KEY, true)
                line.startsWith("---") -> emit(lineStart, nl, COLOR_NULL, false)
                line.isNotEmpty() -> emit(lineStart, nl, activeColor, false)
            }
            lineStart = nl + 1
        }
    }

    private inline fun tokenizeJson(
        s: String,
        limit: Int,
        emit: (start: Int, end: Int, colorInt: Int, bold: Boolean) -> Unit
    ) {
        var i = 0
        while (i < limit) {
            val c = s[i]
            when {
                c == '"' -> {
                    val start = i
                    i++
                    while (i < limit) {
                        val ch = s[i]
                        if (ch == '\\' && i + 1 < limit) {
                            i += 2
                        } else if (ch == '"') {
                            i++
                            break
                        } else {
                            i++
                        }
                    }
                    val end = i
                    var look = end
                    while (look < limit && s[look].isWhitespace()) look++
                    val isKey = look < limit && s[look] == ':'
                    emit(start, end, if (isKey) COLOR_KEY else COLOR_STRING, isKey)
                }
                c == '{' || c == '}' || c == '[' || c == ']' || c == ':' || c == ',' -> {
                    emit(i, i + 1, COLOR_PUNCT, false)
                    i++
                }
                c == '-' || c in '0'..'9' -> {
                    val start = i
                    i++
                    while (i < limit && (s[i] in '0'..'9' || s[i] == '.' || s[i] == 'e' || s[i] == 'E' || s[i] == '+' || s[i] == '-')) {
                        i++
                    }
                    emit(start, i, COLOR_NUMBER, false)
                }
                s.regionMatches(i, "true", 0, 4) && isTokenBoundary(s, i + 4, limit) -> {
                    emit(i, i + 4, COLOR_BOOL, true)
                    i += 4
                }
                s.regionMatches(i, "false", 0, 5) && isTokenBoundary(s, i + 5, limit) -> {
                    emit(i, i + 5, COLOR_BOOL, true)
                    i += 5
                }
                s.regionMatches(i, "null", 0, 4) && isTokenBoundary(s, i + 4, limit) -> {
                    emit(i, i + 4, COLOR_NULL, false)
                    i += 4
                }
                else -> i++
            }
        }
    }

    private fun isTokenBoundary(s: String, idx: Int, limit: Int): Boolean {
        if (idx >= limit) return true
        val ch = s[idx]
        return !ch.isLetterOrDigit() && ch != '_'
    }

    private inline fun tokenizeHex(
        s: String,
        limit: Int,
        emit: (start: Int, end: Int, colorInt: Int, bold: Boolean) -> Unit
    ) {
        var lineStart = 0
        while (lineStart < limit) {
            val nl = s.indexOf('\n', lineStart).let { if (it < 0 || it > limit) limit else it }
            val colon = s.indexOf(':', lineStart)
            if (colon in (lineStart + 1) until nl && colon - lineStart <= 8) {
                emit(lineStart, colon + 1, COLOR_KEY, true)
                val pipe = s.indexOf('|', colon + 1)
                if (pipe in (colon + 1) until nl) {
                    emit(colon + 1, pipe, COLOR_TEXT, false)
                    emit(pipe, pipe + 1, COLOR_NULL, false)
                    emit(pipe + 1, nl, COLOR_STRING, false)
                } else {
                    emit(colon + 1, nl, COLOR_TEXT, false)
                }
            } else if (lineStart < nl) {
                emit(lineStart, nl, COLOR_NULL, false)
            }
            lineStart = nl + 1
        }
    }

    private inline fun tokenizeKeyValue(
        s: String,
        limit: Int,
        emit: (start: Int, end: Int, colorInt: Int, bold: Boolean) -> Unit
    ) {
        var lineStart = 0
        while (lineStart < limit) {
            val nl = s.indexOf('\n', lineStart).let { if (it < 0 || it > limit) limit else it }
            val line = s.substring(lineStart, nl)
            val trimmed = line.trim()
            if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                emit(lineStart, nl, COLOR_KEY, true)
            } else if (trimmed.startsWith("---")) {
                emit(lineStart, nl, COLOR_NULL, false)
            } else {
                val colon = line.indexOf(':')
                if (colon in 1 until line.length) {
                    emit(lineStart, lineStart + colon, COLOR_KEY, true)
                    emit(lineStart + colon, lineStart + colon + 1, COLOR_PUNCT, false)
                    val valStart = lineStart + colon + 1
                    val rawVal = s.substring(valStart, nl).trim()
                    val (valColor, bold) = when {
                        rawVal.equals("true", true) -> COLOR_STRING to true
                        rawVal.equals("false", true) -> COLOR_BOOL to true
                        rawVal == "-" || rawVal == "null" || rawVal.startsWith("<") -> COLOR_NULL to false
                        rawVal.startsWith("#") || rawVal.startsWith("0x", true) || rawVal.firstOrNull()?.isDigit() == true -> COLOR_NUMBER to false
                        else -> COLOR_TEXT to false
                    }
                    if (valStart < nl) emit(valStart, nl, valColor, bold)
                } else if (lineStart < nl) {
                    emit(lineStart, nl, COLOR_PUNCT, false)
                }
            }
            lineStart = nl + 1
        }
    }

    private inline fun tokenizeMulti(
        s: String,
        limit: Int,
        emit: (start: Int, end: Int, colorInt: Int, bold: Boolean) -> Unit
    ) {
        val jsonTag = "[JSON PRETTY]"
        val idx = s.indexOf(jsonTag)
        if (idx >= 0 && idx < limit) {
            emit(idx, (idx + jsonTag.length).coerceAtMost(limit), COLOR_KEY, true)
            val jsonStart = (idx + jsonTag.length).coerceAtMost(limit)
            val nextSection = listOf("[URL DECODED]", "[BASE64]")
                .map { s.indexOf(it, jsonStart) }
                .filter { it >= 0 }
                .minOrNull()
                ?.coerceAtMost(limit) ?: limit
            val slice = s.substring(jsonStart, nextSection)
            tokenizeJson(slice, slice.length) { st, en, col, bold ->
                emit(jsonStart + st, jsonStart + en, col, bold)
            }
            if (nextSection < limit) {
                val rest = s.substring(nextSection, limit)
                tokenizeKeyValue(rest, rest.length) { st, en, col, bold ->
                    emit(nextSection + st, nextSection + en, col, bold)
                }
            }
        } else {
            tokenizeKeyValue(s, limit, emit)
        }
    }
}
