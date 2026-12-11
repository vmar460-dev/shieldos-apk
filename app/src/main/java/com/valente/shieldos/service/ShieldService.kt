package com.valente.shieldos.service

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class ShieldService : LifecycleService() {

    companion object {
        private const val NOTIFICATION_ID = 1001
        private const val ACTION_STOP = "com.valente.shieldos.STOP_SERVICE"

        fun start(context: Context) {
            val intent = Intent(context, ShieldService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, ShieldService::class.java))
        }
    }

    override fun onCreate() {
        super.onCreate()
        startForeground(NOTIFICATION_ID, buildNotification())

        try {
            val prefs = getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
            if (prefs.getBoolean("ai_bot_enabled", true)) {
                com.valente.shieldos.service.LocalAIBotService.start(this)
            }
        } catch (e: Exception) { /* AI bot is optional */ }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        // Keep alive heartbeat
        lifecycleScope.launch {
            while (isActive) {
                delay(60_000L) // pulse every minute
            }
        }
        return START_STICKY
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, ShieldService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, ShieldOSApplication.CHANNEL_SERVICE)
            .setContentTitle("ShieldOS Active")
            .setContentText("Protecting your device")
            .setSmallIcon(R.drawable.ic_shield)
            .setContentIntent(openIntent)
            .addAction(0, "Stop", stopIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }
}
