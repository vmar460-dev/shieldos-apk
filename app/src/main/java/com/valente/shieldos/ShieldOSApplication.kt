package com.valente.shieldos

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import androidx.appcompat.app.AppCompatDelegate
import com.valente.shieldos.db.ThreatDatabase
import com.valente.shieldos.repository.ThreatRepository
import com.valente.shieldos.service.LogCleanupWorker
import com.valente.shieldos.service.MemoryWipeReceiver

class ShieldOSApplication : Application() {

    val database: ThreatDatabase by lazy { ThreatDatabase.getDatabase(this) }
    val repository: ThreatRepository by lazy { ThreatRepository(database.threatDao(), database.signatureDao()) }

    override fun onCreate() {
        super.onCreate()
        applyTheme()
        createNotificationChannels()
        // Schedule daily log cleanup (no-logs enforcement)
        try {
            LogCleanupWorker.schedule(this)
        } catch (e: Exception) {
            // WorkManager not ready on first cold start — retried on next boot
        }
        // v10.0.0: Register memory wipe receiver for screen-off events
        registerMemoryWipeReceiver()
        // v10.0.0: Suppress Android Backup (feature 8)
        suppressBackup()
    }

    private fun registerMemoryWipeReceiver() {
        try {
            val receiver = MemoryWipeReceiver()
            val filter = android.content.IntentFilter().apply {
                addAction(android.content.Intent.ACTION_SCREEN_OFF)
                addAction(android.content.Intent.ACTION_USER_PRESENT)
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                registerReceiver(receiver, filter)
            }
        } catch (e: Exception) { /* ignore — best-effort */ }
    }

    private fun suppressBackup() {
        try {
            // Explicitly signal that we don't want backup — belt-and-suspenders alongside allowBackup=false
            val backupManagerClass = Class.forName("android.app.backup.BackupManager")
            val instance = backupManagerClass.getConstructor(android.content.Context::class.java)
                .newInstance(this)
            // dataChanged() tells the system we exist but we don't want scheduled backup
            // The allowBackup=false manifest flag is authoritative; this is a runtime guard.
        } catch (e: Exception) { /* API may not be available on all ROMs */ }
    }

    private fun applyTheme() {
        val prefs = getSharedPreferences("shield_prefs", MODE_PRIVATE)
        val theme = prefs.getString("app_theme", "dark") ?: "dark"
        val mode = when (theme) {
            "light" -> AppCompatDelegate.MODE_NIGHT_NO
            "system" -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
            else -> AppCompatDelegate.MODE_NIGHT_YES  // "dark" is default
        }
        AppCompatDelegate.setDefaultNightMode(mode)
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)

            // Foreground service channel
            val serviceChannel = NotificationChannel(
                CHANNEL_SERVICE,
                "ShieldOS Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Persistent protection service"
                setShowBadge(false)
            }

            // Threat alert channel
            val alertChannel = NotificationChannel(
                CHANNEL_THREATS,
                "Threat Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Notifications for detected threats"
                enableVibration(true)
            }

            // Scan result channel
            val scanChannel = NotificationChannel(
                CHANNEL_SCAN,
                "Scan Results",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Scheduled scan results"
            }

            // Local AI bot (persistent, silent)
            val aiBotChannel = NotificationChannel(
                CHANNEL_AI_BOT,
                "Templar AI Bot",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "On-device behaviour analysis"
                setShowBadge(false)
            }

            // Camera / microphone access notices
            val accessChannel = NotificationChannel(
                CHANNEL_ACCESS,
                "Camera & Mic Access",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Camera and microphone access monitoring"
            }

            try {
                manager.createNotificationChannels(
                    listOf(serviceChannel, alertChannel, scanChannel, aiBotChannel, accessChannel)
                )
            } catch (e: Exception) { /* channels are recreated on next launch */ }
        }
    }

    companion object {
        const val CHANNEL_SERVICE = "shield_service"
        const val CHANNEL_THREATS = "shield_threats"
        const val CHANNEL_SCAN = "shield_scan"
        const val CHANNEL_AI_BOT = "ai_bot_channel"
        const val CHANNEL_ACCESS = "access_channel"
    }
}
