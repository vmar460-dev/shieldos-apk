package com.valente.shieldos.service

import android.accessibilityservice.AccessibilityService
import android.app.NotificationManager
import android.view.accessibility.AccessibilityEvent
import androidx.core.app.NotificationCompat
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication

class BiometricGuardService : AccessibilityService() {

    override fun onAccessibilityEvent(event: AccessibilityEvent) {
        if (event.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val prefs = getSharedPreferences("shield_prefs", MODE_PRIVATE)
        if (!prefs.getBoolean("biometric_guard_enabled", false)) return
        val className = event.className?.toString() ?: return
        val isBiometricDialog = className.contains("BiometricPrompt", ignoreCase = true) ||
            className.contains("FingerprintDialog", ignoreCase = true) ||
            className.contains("AuthenticationDialog", ignoreCase = true)
        if (isBiometricDialog) {
            checkForOverlayDuringBiometric()
        }
    }

    private fun checkForOverlayDuringBiometric() {
        try {
            val rootNode = rootInActiveWindow ?: return
            if (rootNode.childCount > 0) {
                showBiometricAlert()
            }
        } catch (e: Exception) { /* skip */ }
    }

    private fun showBiometricAlert() {
        try {
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            val notification = NotificationCompat.Builder(this, ShieldOSApplication.CHANNEL_THREATS)
                .setContentTitle("⚠️ Overlay Attack During Authentication")
                .setContentText("A window overlay was detected during biometric authentication. This may be an attack!")
                .setSmallIcon(R.drawable.ic_threat)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .build()
            nm.notify(9001, notification)
        } catch (e: Exception) { /* skip */ }
    }

    override fun onInterrupt() {}
}
