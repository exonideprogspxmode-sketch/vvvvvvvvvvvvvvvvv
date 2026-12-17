package com.example

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import com.example.overlay.FloatingHudService
import com.example.ui.TargsCodexApp
import com.example.ui.TargsViewModel
import com.example.ui.theme.TargsCodexTheme

class MainActivity : ComponentActivity() {

    private val viewModel: TargsViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(0xFF060A0E.toInt()),
            navigationBarStyle = SystemBarStyle.dark(0xFF060A0E.toInt())
        )
        handleLaunchIntent(intent)
        setContent {
            TargsCodexTheme {
                TargsCodexApp(viewModel = viewModel)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLaunchIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshOverlayAndBatteryPermissions()
    }

    private fun handleLaunchIntent(intent: Intent?) {
        val route = intent?.getStringExtra(FloatingHudService.EXTRA_OPEN_TAB)
        if (!route.isNullOrBlank()) {
            viewModel.requestRouteNavigation(route)
            intent.removeExtra(FloatingHudService.EXTRA_OPEN_TAB)
        }
        if (intent?.getBooleanExtra(FloatingHudService.EXTRA_REQUEST_MIC_PERMISSION, false) == true) {
            viewModel.requestMicPermissionPrompt(true)
            intent.removeExtra(FloatingHudService.EXTRA_REQUEST_MIC_PERMISSION)
        }
    }
}
