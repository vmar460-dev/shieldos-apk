package com.valente.shieldos.core

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit

class ModeManager(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun isModeSelected(): Boolean = prefs.getBoolean(KEY_MODE_SELECTED, false)

    fun getCurrentMode(): AppMode {
        val name = prefs.getString(KEY_MODE, null) ?: return AppMode.STANDARD
        return runCatching { AppMode.valueOf(name) }.getOrDefault(AppMode.STANDARD)
    }

    fun setMode(mode: AppMode) {
        prefs.edit {
            putString(KEY_MODE, mode.name)
            putBoolean(KEY_MODE_SELECTED, true)
        }
    }

    fun isGrapheneOSMode(): Boolean = getCurrentMode() == AppMode.GRAPHENE_OS

    fun isRemoteUpdatesEnabled(): Boolean =
        !isGrapheneOSMode() && prefs.getBoolean(KEY_REMOTE_UPDATES, false)

    fun setRemoteUpdatesEnabled(enabled: Boolean) {
        if (isGrapheneOSMode()) return
        prefs.edit { putBoolean(KEY_REMOTE_UPDATES, enabled) }
    }

    fun isTelemetryEnabled(): Boolean =
        !isGrapheneOSMode() && prefs.getBoolean(KEY_TELEMETRY, false)

    fun getScanIntervalHours(): Int =
        prefs.getInt(KEY_SCAN_INTERVAL, 1)

    fun setScanIntervalHours(hours: Int) {
        prefs.edit { putInt(KEY_SCAN_INTERVAL, hours.coerceIn(1, 24)) }
    }

    fun isVpnMonitorEnabled(): Boolean =
        prefs.getBoolean(KEY_VPN_MONITOR, false)

    fun setVpnMonitorEnabled(enabled: Boolean) {
        prefs.edit { putBoolean(KEY_VPN_MONITOR, enabled) }
    }

    companion object {
        private const val PREFS_NAME = "shield_prefs"
        private const val KEY_MODE_SELECTED = "mode_selected"
        private const val KEY_MODE = "app_mode"
        private const val KEY_REMOTE_UPDATES = "remote_updates"
        private const val KEY_TELEMETRY = "telemetry"
        private const val KEY_SCAN_INTERVAL = "scan_interval_hours"
        private const val KEY_VPN_MONITOR = "vpn_monitor"
    }
}
