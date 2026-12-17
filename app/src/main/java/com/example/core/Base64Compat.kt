package com.example.core

import android.os.Build
import android.util.Base64 as AndroidBase64
import java.util.Base64 as JavaBase64

internal object Base64Compat {
    fun encodeNoWrap(bytes: ByteArray): String {
        return if (Build.VERSION.SDK_INT in 1..25) {
            AndroidBase64.encodeToString(bytes, AndroidBase64.NO_WRAP)
        } else {
            JavaBase64.getEncoder().encodeToString(bytes)
        }
    }

    fun decode(input: String): ByteArray {
        val clean = input.trim()
        val isUrlSafe = clean.indexOf('-') >= 0 || clean.indexOf('_') >= 0
        return if (Build.VERSION.SDK_INT in 1..25) {
            val flags = if (isUrlSafe) AndroidBase64.URL_SAFE else AndroidBase64.DEFAULT
            AndroidBase64.decode(clean, flags)
        } else if (isUrlSafe) {
            val compact = buildString(clean.length) {
                for (ch in clean) {
                    if (!ch.isWhitespace()) append(ch)
                }
            }
            JavaBase64.getUrlDecoder().decode(compact)
        } else {
            JavaBase64.getMimeDecoder().decode(clean)
        }
    }
}
