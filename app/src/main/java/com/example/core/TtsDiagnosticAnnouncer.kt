package com.example.core

import android.content.Context
import android.speech.tts.TextToSpeech
import java.util.Locale
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Official Android TextToSpeech helper with startup utterance queueing so voice announcements
 * for target app selection, capture start/stop, firewall toggles, and alerts always speak cleanly.
 */
class TtsDiagnosticAnnouncer(private val context: Context) {

    @Volatile
    private var tts: TextToSpeech? = null
    private val ready = AtomicBoolean(false)
    private val initializing = AtomicBoolean(false)
    private val pendingQueue = ConcurrentLinkedQueue<Pair<String, Boolean>>()

    fun ensureInitialized() {
        if (tts != null || !initializing.compareAndSet(false, true)) return
        runCatching {
            tts = TextToSpeech(context.applicationContext) { status ->
                initializing.set(false)
                if (status == TextToSpeech.SUCCESS) {
                    runCatching { tts?.language = Locale.US }
                    runCatching { tts?.setSpeechRate(1.06f) }
                    ready.set(true)
                    flushPending()
                } else {
                    ready.set(false)
                    pendingQueue.clear()
                    runCatching { tts?.shutdown() }
                    tts = null
                }
            }
        }.onFailure {
            initializing.set(false)
            ready.set(false)
            pendingQueue.clear()
            tts = null
        }
    }

    /**
     * Speaks interactive action feedback immediately (flushing stale action chatter).
     */
    fun speakAction(message: String) {
        enqueueOrSpeak(message, flush = true)
    }

    /**
     * Speaks alerts without interrupting higher-priority queued items.
     */
    fun speak(message: String) {
        enqueueOrSpeak(message, flush = false)
    }

    private fun enqueueOrSpeak(message: String, flush: Boolean) {
        val clean = message.trim()
        if (clean.isEmpty()) return
        ensureInitialized()
        if (ready.get()) {
            val mode = if (flush) TextToSpeech.QUEUE_FLUSH else TextToSpeech.QUEUE_ADD
            runCatching {
                tts?.speak(clean, mode, null, "targs_tts_${System.nanoTime()}")
            }
        } else {
            if (flush) pendingQueue.clear()
            if (pendingQueue.size < 4) {
                pendingQueue.offer(clean to flush)
            }
        }
    }

    private fun flushPending() {
        while (true) {
            val item = pendingQueue.poll() ?: break
            val mode = if (item.second) TextToSpeech.QUEUE_FLUSH else TextToSpeech.QUEUE_ADD
            runCatching {
                tts?.speak(item.first, mode, null, "targs_tts_${System.nanoTime()}")
            }
        }
    }

    fun shutdown() {
        ready.set(false)
        initializing.set(false)
        pendingQueue.clear()
        runCatching {
            tts?.stop()
            tts?.shutdown()
        }
        tts = null
    }
}
