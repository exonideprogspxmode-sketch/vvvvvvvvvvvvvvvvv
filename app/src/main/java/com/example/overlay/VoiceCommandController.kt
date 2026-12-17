package com.example.overlay

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import android.util.Log
import androidx.core.content.ContextCompat
import java.util.Locale

/**
 * Lightweight on-device Android SpeechRecognizer controller for the floating Voice AI Command Orb.
 *
 * - Runs strictly on the main thread (required by Android SpeechRecognizer).
 * - Uses an extensible command registry sorted by phrase length descending so specific commands
 *   (e.g. "open free fire max") always win over shorter prefixes ("open free fire").
 * - Enforces a 120-second idle standby watchdog so the microphone does not drain battery.
 */
class VoiceCommandController(
    private val context: Context,
    private val onStateChanged: (VoiceState, String?) -> Unit,
    private val onRmsChanged: (Float) -> Unit,
    private val onCommandMatched: (VoiceCommand, String) -> Unit
) {
    enum class VoiceState {
        IDLE,
        STANDBY,
        LISTENING,
        MATCHED,
        UNAVAILABLE,
        NO_PERMISSION
    }

    data class VoiceCommand(
        val id: String,
        val phrases: List<String>,
        val description: String
    )

    companion object {
        const val CMD_OPEN_CONTROL = "OPEN_CONTROL"
        const val CMD_CLOSE_CONTROL = "CLOSE_CONTROL"
        const val CMD_OPEN_PACKETS = "OPEN_PACKETS"
        const val CMD_CLOSE_PACKETS = "CLOSE_PACKETS"
        const val CMD_START_CAPTURE = "START_CAPTURE"
        const val CMD_STOP_CAPTURE = "STOP_CAPTURE"
        const val CMD_CLEAR_PACKETS = "CLEAR_PACKETS"
        const val CMD_OPEN_FF_MAX = "OPEN_FF_MAX"
        const val CMD_OPEN_FF = "OPEN_FF"

        private const val TAG = "VoiceCommandCtrl"
        private const val IDLE_STANDBY_MS = 120_000L
        private const val REARM_DELAY_MS = 450L
        private const val BUSY_BACKOFF_MS = 1_000L
        private const val MATCH_FLASH_MS = 1_100L
        private val NON_ALNUM_REGEX = Regex("[^a-z0-9\\s]")
        private val MULTI_SPACE_REGEX = Regex("\\s+")
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val commands = mutableListOf<VoiceCommand>()
    private var sortedPhrases: List<Pair<String, VoiceCommand>> = emptyList()

    private var recognizer: SpeechRecognizer? = null
    private var enabled = false
    private var state: VoiceState = VoiceState.IDLE
    private var isListeningSession = false
    private var consecutiveErrors = 0

    private val standbyRunnable = Runnable {
        safeInvoke("standbyRunnable") {
            if (!enabled) return@safeInvoke
            enterStandby("Standby — tap mic")
        }
    }

    private val rearmRunnable = Runnable {
        safeInvoke("rearmRunnable") {
            if (!enabled || state == VoiceState.STANDBY || state == VoiceState.IDLE) return@safeInvoke
            startListeningSession()
        }
    }

    init {
        registerDefaultCommands()
    }

    private fun registerDefaultCommands() {
        registerCommand(
            VoiceCommand(
                id = CMD_OPEN_CONTROL,
                phrases = listOf("open floating window", "show floating window", "open control", "show control", "show hud", "open hud"),
                description = "Expand main control window"
            )
        )
        registerCommand(
            VoiceCommand(
                id = CMD_CLOSE_CONTROL,
                phrases = listOf("close floating window", "hide floating window", "close control", "hide control", "minimize window", "minimize"),
                description = "Minimize main control window"
            )
        )
        registerCommand(
            VoiceCommand(
                id = CMD_OPEN_PACKETS,
                phrases = listOf("open packet window", "show packet window", "open packet viewer", "show packets", "open packets"),
                description = "Open independent packet viewer"
            )
        )
        registerCommand(
            VoiceCommand(
                id = CMD_CLOSE_PACKETS,
                phrases = listOf("close packet window", "hide packet window", "close packet viewer", "hide packets", "close packets"),
                description = "Close independent packet viewer"
            )
        )
        registerCommand(
            VoiceCommand(
                id = CMD_START_CAPTURE,
                phrases = listOf("start capturing", "start capture", "resume capture", "play capture", "start", "play"),
                description = "Start packet capture"
            )
        )
        registerCommand(
            VoiceCommand(
                id = CMD_STOP_CAPTURE,
                phrases = listOf("stop capturing", "stop capture", "pause capture", "end capture", "stop"),
                description = "Stop packet capture"
            )
        )
        registerCommand(
            VoiceCommand(
                id = CMD_CLEAR_PACKETS,
                phrases = listOf("clear all packets", "clear packets", "clear all", "wipe packets"),
                description = "Clear live captured packets"
            )
        )
        registerCommand(
            VoiceCommand(
                id = CMD_OPEN_FF_MAX,
                phrases = listOf("open free fire max", "launch free fire max", "start free fire max"),
                description = "Launch Free Fire MAX"
            )
        )
        registerCommand(
            VoiceCommand(
                id = CMD_OPEN_FF,
                phrases = listOf("open free fire", "launch free fire", "start free fire"),
                description = "Launch Free Fire"
            )
        )
    }

    fun registerCommand(command: VoiceCommand) {
        commands.removeAll { it.id == command.id }
        commands.add(command)
        sortedPhrases = commands
            .flatMap { cmd -> cmd.phrases.map { normalize(it) to cmd } }
            .filter { it.first.isNotEmpty() }
            .sortedByDescending { it.first.length }
    }

    fun currentState(): VoiceState = state

    fun isActive(): Boolean = enabled && state == VoiceState.LISTENING

    fun match(utterance: String): VoiceCommand? {
        val norm = normalize(utterance)
        if (norm.isEmpty()) return null
        val padded = " $norm "
        // Exact full match first
        sortedPhrases.firstOrNull { it.first == norm }?.let { return it.second }
        // Word-boundary phrase containment (longest phrase first)
        return sortedPhrases.firstOrNull { (phrase, _) ->
            padded.contains(" $phrase ")
        }?.second
    }

    private fun normalize(raw: String): String {
        return raw.lowercase(Locale.US)
            .replace(NON_ALNUM_REGEX, " ")
            .replace(MULTI_SPACE_REGEX, " ")
            .trim()
    }

    fun startListening() {
        runOnMain {
            if (!hasMicPermission()) {
                enabled = false
                destroyRecognizer()
                setState(VoiceState.NO_PERMISSION, "MIC?")
                return@runOnMain
            }
            val available = runCatching {
                SpeechRecognizer.isRecognitionAvailable(context)
            }.onFailure {
                Log.w(TAG, "isRecognitionAvailable failed", it)
            }.getOrDefault(false)
            if (!available) {
                enabled = false
                destroyRecognizer()
                setState(VoiceState.UNAVAILABLE, "No speech engine")
                return@runOnMain
            }
            enabled = true
            consecutiveErrors = 0
            resetStandbyTimer()
            if (isListeningSession && state == VoiceState.LISTENING) return@runOnMain
            startListeningSession()
        }
    }

    fun toggleListeningOrStandby() {
        runOnMain {
            when (state) {
                VoiceState.LISTENING, VoiceState.MATCHED -> enterStandby("Standby")
                else -> startListening()
            }
        }
    }

    fun markNoPermission(label: String = "MIC?") {
        runOnMain {
            enabled = false
            mainHandler.removeCallbacks(rearmRunnable)
            mainHandler.removeCallbacks(standbyRunnable)
            destroyRecognizer()
            emitRms(0f)
            setState(VoiceState.NO_PERMISSION, label)
        }
    }

    fun enterStandby(reason: String? = "Standby") {
        runOnMain {
            mainHandler.removeCallbacks(rearmRunnable)
            mainHandler.removeCallbacks(standbyRunnable)
            destroyRecognizer()
            emitRms(0f)
            setState(VoiceState.STANDBY, reason)
        }
    }

    fun stopAndRelease() {
        runOnMain {
            enabled = false
            mainHandler.removeCallbacksAndMessages(null)
            destroyRecognizer()
            emitRms(0f)
            setState(VoiceState.IDLE, null)
        }
    }

    fun hasMicPermission(): Boolean = runCatching {
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.RECORD_AUDIO
        ) == PackageManager.PERMISSION_GRANTED
    }.onFailure {
        Log.w(TAG, "hasMicPermission check failed", it)
    }.getOrDefault(false)

    private fun startListeningSession() {
        mainHandler.removeCallbacks(rearmRunnable)
        if (!enabled) return
        if (!hasMicPermission()) {
            enabled = false
            destroyRecognizer()
            setState(VoiceState.NO_PERMISSION, "MIC?")
            return
        }
        runCatching {
            val sr = recognizer ?: SpeechRecognizer.createSpeechRecognizer(context.applicationContext).also {
                it.setRecognitionListener(listener)
                recognizer = it
            }
            val intent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
                putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
                putExtra(RecognizerIntent.EXTRA_LANGUAGE, Locale.US.toLanguageTag())
                putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 4)
                putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true)
                putExtra(RecognizerIntent.EXTRA_CALLING_PACKAGE, context.packageName)
                putExtra(RecognizerIntent.EXTRA_SPEECH_INPUT_MINIMUM_LENGTH_MILLIS, 1_500L)
                putExtra(RecognizerIntent.EXTRA_SPEECH_INPUT_COMPLETE_SILENCE_LENGTH_MILLIS, 1_100L)
                putExtra(RecognizerIntent.EXTRA_SPEECH_INPUT_POSSIBLY_COMPLETE_SILENCE_LENGTH_MILLIS, 900L)
            }
            isListeningSession = true
            setState(VoiceState.LISTENING, "Listening...")
            sr.startListening(intent)
        }.onFailure { err ->
            Log.w(TAG, "startListeningSession failed", err)
            isListeningSession = false
            destroyRecognizer()
            if (err is SecurityException && !hasMicPermission()) {
                enabled = false
                setState(VoiceState.NO_PERMISSION, "MIC?")
            } else {
                enterStandby("Mic busy — tap")
            }
        }
    }

    private fun resetStandbyTimer() {
        mainHandler.removeCallbacks(standbyRunnable)
        if (enabled) {
            mainHandler.postDelayed(standbyRunnable, IDLE_STANDBY_MS)
        }
    }

    private fun scheduleRearm(delayMs: Long) {
        mainHandler.removeCallbacks(rearmRunnable)
        if (enabled && state != VoiceState.STANDBY && state != VoiceState.IDLE) {
            mainHandler.postDelayed(rearmRunnable, delayMs)
        }
    }

    private fun destroyRecognizer() {
        isListeningSession = false
        val current = recognizer ?: return
        recognizer = null
        runCatching { current.cancel() }
        runCatching { current.destroy() }
    }

    private fun setState(newState: VoiceState, label: String?) {
        state = newState
        safeInvoke("onStateChanged") { onStateChanged(newState, label) }
    }

    private fun emitRms(rms: Float) {
        safeInvoke("onRmsChanged") { onRmsChanged(rms) }
    }

    private inline fun safeInvoke(label: String, block: () -> Unit) {
        try {
            block()
        } catch (t: Throwable) {
            Log.w(TAG, "Suppressed voice error in $label", t)
        }
    }

    private fun runOnMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            safeInvoke("runOnMain-inline", block)
        } else {
            mainHandler.post { safeInvoke("runOnMain-post", block) }
        }
    }

    private val listener = object : RecognitionListener {
        override fun onReadyForSpeech(params: Bundle?) = safeInvoke("onReadyForSpeech") {
            if (!enabled) return
            consecutiveErrors = 0
            setState(VoiceState.LISTENING, "Listening...")
        }

        override fun onBeginningOfSpeech() = safeInvoke("onBeginningOfSpeech") {
            resetStandbyTimer()
        }

        override fun onRmsChanged(rmsdB: Float) = safeInvoke("onRmsChanged") {
            if (state != VoiceState.LISTENING) return
            val normalized = ((rmsdB - 1f) / 10f).coerceIn(0f, 1f)
            emitRms(normalized)
        }

        override fun onBufferReceived(buffer: ByteArray?) = Unit

        override fun onEndOfSpeech() = safeInvoke("onEndOfSpeech") {
            emitRms(0f)
        }

        override fun onPartialResults(partialResults: Bundle?) = safeInvoke("onPartialResults") {
            if (!enabled || state != VoiceState.LISTENING) return
            val matches = partialResults?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)
            val top = matches?.firstOrNull()?.trim().orEmpty()
            if (top.isNotEmpty()) {
                safeInvoke("onStateChanged-partial") { onStateChanged(VoiceState.LISTENING, top) }
            }
        }

        override fun onResults(results: Bundle?) = safeInvoke("onResults") {
            isListeningSession = false
            emitRms(0f)
            if (!enabled) return
            val candidates = results?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION).orEmpty()
            var matched: Pair<VoiceCommand, String>? = null
            for (candidate in candidates) {
                val cmd = match(candidate)
                if (cmd != null) {
                    matched = cmd to candidate
                    break
                }
            }
            if (matched != null) {
                consecutiveErrors = 0
                resetStandbyTimer()
                val (cmd, utterance) = matched
                setState(VoiceState.MATCHED, utterance)
                safeInvoke("onCommandMatched") { onCommandMatched(cmd, utterance) }
                // Re-arm only if the command did not stop voice capture
                if (enabled) {
                    scheduleRearm(MATCH_FLASH_MS)
                }
            } else {
                val top = candidates.firstOrNull()?.trim()
                if (!top.isNullOrEmpty()) {
                    safeInvoke("onStateChanged-nomatch") { onStateChanged(VoiceState.LISTENING, "? $top") }
                }
                scheduleRearm(REARM_DELAY_MS)
            }
        }

        override fun onError(error: Int) = safeInvoke("onError") {
            isListeningSession = false
            emitRms(0f)
            if (!enabled) return
            when (error) {
                SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS -> {
                    enabled = false
                    destroyRecognizer()
                    setState(VoiceState.NO_PERMISSION, "MIC?")
                }
                SpeechRecognizer.ERROR_NO_MATCH,
                SpeechRecognizer.ERROR_SPEECH_TIMEOUT -> {
                    scheduleRearm(REARM_DELAY_MS)
                }
                SpeechRecognizer.ERROR_RECOGNIZER_BUSY -> {
                    destroyRecognizer()
                    scheduleRearm(BUSY_BACKOFF_MS)
                }
                SpeechRecognizer.ERROR_AUDIO,
                SpeechRecognizer.ERROR_CLIENT,
                SpeechRecognizer.ERROR_SERVER,
                SpeechRecognizer.ERROR_NETWORK,
                SpeechRecognizer.ERROR_NETWORK_TIMEOUT -> {
                    consecutiveErrors++
                    destroyRecognizer()
                    if (consecutiveErrors >= 4) {
                        enterStandby("Standby — tap mic")
                    } else {
                        scheduleRearm(BUSY_BACKOFF_MS * consecutiveErrors)
                    }
                }
                else -> {
                    consecutiveErrors++
                    destroyRecognizer()
                    if (consecutiveErrors >= 4) {
                        enterStandby("Standby — tap mic")
                    } else {
                        scheduleRearm(BUSY_BACKOFF_MS)
                    }
                }
            }
        }

        override fun onEvent(eventType: Int, params: Bundle?) = Unit
    }
}
