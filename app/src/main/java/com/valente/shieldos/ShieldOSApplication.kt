package com.valente.shieldos

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.valente.shieldos.db.ThreatDatabase
import com.valente.shieldos.repository.ThreatRepository

class ShieldOSApplication : Application() {

    val database: ThreatDatabase by lazy { ThreatDatabase.getDatabase(this) }
    val repository: ThreatRepository by lazy { ThreatRepository(database.threatDao(), database.signatureDao()) }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannels()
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
