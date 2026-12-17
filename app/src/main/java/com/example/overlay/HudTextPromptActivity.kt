package com.example.overlay

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.TextView
import com.example.R

/**
 * Lightweight translucent IME dialog activity launched from the Floating HUD search trigger.
 * Keeps the overlay itself permanently FLAG_NOT_FOCUSABLE so Android never flashes black screens
 * or drops soft-keyboard focus when typing into the HUD filter.
 */
class HudTextPromptActivity : Activity() {

    private lateinit var etSearch: EditText
    private var targetScope: String = SCOPE_VIEWER

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_hud_text_prompt)

        etSearch = findViewById(R.id.etSearchPrompt)
        applyPromptIntent(intent)

        findViewById<FrameLayout>(R.id.promptBackdrop).setOnClickListener {
            finish()
        }

        findViewById<TextView>(R.id.btnPromptPaste).setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
            if (!clip.isNullOrEmpty()) {
                etSearch.setText(clip)
                etSearch.setSelection(etSearch.text.length)
            }
        }

        findViewById<TextView>(R.id.btnPromptClear).setOnClickListener {
            etSearch.setText("")
            emitQuery("")
        }

        findViewById<TextView>(R.id.btnPromptCancel).setOnClickListener {
            finish()
        }

        findViewById<TextView>(R.id.btnPromptApply).setOnClickListener {
            applyAndFinish()
        }

        etSearch.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE || actionId == EditorInfo.IME_ACTION_SEARCH) {
                applyAndFinish()
                true
            } else {
                false
            }
        }

        etSearch.requestFocus()
        etSearch.postDelayed({
            val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.showSoftInput(etSearch, InputMethodManager.SHOW_IMPLICIT)
        }, 80L)
    }

    override fun onNewIntent(newIntent: Intent) {
        super.onNewIntent(newIntent)
        setIntent(newIntent)
        if (::etSearch.isInitialized) {
            applyPromptIntent(newIntent)
        }
    }

    private fun applyPromptIntent(src: Intent?) {
        targetScope = src?.getStringExtra(EXTRA_TARGET_SCOPE) ?: SCOPE_VIEWER
        val initial = src?.getStringExtra(EXTRA_INITIAL_QUERY)
            ?: if (targetScope == SCOPE_APP) TelemetryBus.snapshot.value.trafficRules.searchQuery else ""
        etSearch.setText(initial)
        etSearch.setSelection(etSearch.text.length)
    }

    private fun applyAndFinish() {
        val query = etSearch.text?.toString()?.trim().orEmpty()
        emitQuery(query)
        finish()
    }

    private fun emitQuery(query: String) {
        if (targetScope == SCOPE_VIEWER) {
            TelemetryBus.sendCommand(HudCommand.UpdateViewerSearchQuery(query))
        } else {
            TelemetryBus.sendCommand(HudCommand.UpdateSearchQuery(query))
        }
    }

    companion object {
        const val EXTRA_INITIAL_QUERY = "extra_initial_query"
        const val EXTRA_TARGET_SCOPE = "extra_target_scope"
        const val SCOPE_VIEWER = "viewer"
        const val SCOPE_APP = "app"
    }
}
