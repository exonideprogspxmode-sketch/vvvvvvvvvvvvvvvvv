package com.example.overlay

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import com.example.core.TargsDataStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Optionally starts the Floating HUD foreground service on device boot
 * when enabled in Settings and overlay permission is granted.
 */
class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != "android.intent.action.QUICKBOOT_POWERON") {
            return
        }
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                runCatching {
                    val cfg = TargsDataStore(context.applicationContext).configFlow.first()
                    if (cfg.autoStartOnBoot && Settings.canDrawOverlays(context)) {
                        val svcIntent = Intent(context.applicationContext, FloatingHudService::class.java)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            context.applicationContext.startForegroundService(svcIntent)
                        } else {
                            context.applicationContext.startService(svcIntent)
                        }
                    }
                }
            } finally {
                runCatching { pendingResult.finish() }
            }
        }
    }
}
