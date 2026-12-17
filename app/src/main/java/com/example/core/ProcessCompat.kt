package com.example.core

import android.os.Build
import java.util.concurrent.TimeUnit

internal fun destroyProcessCompat(process: Process?) {
    if (process == null) return
    runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            process.destroyForcibly()
        } else {
            process.destroy()
        }
    }
}

@Throws(InterruptedException::class)
internal fun waitForProcessCompat(process: Process, timeoutMs: Long): Boolean {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        return process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
    }
    val timeoutNs = timeoutMs.coerceIn(0L, Long.MAX_VALUE / 2_000_000L) * 1_000_000L
    val deadlineNs = System.nanoTime() + timeoutNs
    while (true) {
        try {
            process.exitValue()
            return true
        } catch (_: IllegalThreadStateException) {
            val remainingNs = deadlineNs - System.nanoTime()
            if (remainingNs <= 0L) return false
            val sleepMs = (remainingNs / 1_000_000L).coerceIn(1L, 25L)
            Thread.sleep(sleepMs)
        }
    }
}
