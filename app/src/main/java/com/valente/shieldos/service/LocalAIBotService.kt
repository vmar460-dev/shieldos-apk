package com.valente.shieldos.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.app.NotificationCompat
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.detection.ClipboardMonitor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * On-device heuristic "AI bot": periodically cross-checks clipboard-capable
 * apps against active threats and shows the resulting risk level.
 */
class LocalAIBotService : LifecycleService() {

    companion object {
        const val CHANNEL_AI_BOT = "ai_bot_channel"
        private const val NOTIFICATION_ID = 2002
        private const val ANALYSIS_INTERVAL_MS = 30 * 60 * 1000L

        fun start(context: Context) {
            try {
                val intent = Intent(context, LocalAIBotService::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            } catch (e: Exception) { /* background start not allowed right now */ }
        }

        fun stop(context: Context) {
            try {
                context.stopService(Intent(context, LocalAIBotService::class.java))
            } catch (e: Exception) { /* ignore */ }
        }
    }

    private var currentRiskLevel = "LOW"
    private var clipboardMonitor: ClipboardMonitor? = null
    private val handler = Handler(Looper.getMainLooper())

    private val analysisRunnable = object : Runnable {
        override fun run() {
            runHeuristicAnalysis()
            handler.postDelayed(this, ANALYSIS_INTERVAL_MS)
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        try {
            startForeground(NOTIFICATION_ID, buildNotification())
        } catch (e: Exception) {
            // Foreground start refused (e.g. background-start restriction) — give up quietly
            stopSelf()
            return
        }
        clipboardMonitor = ClipboardMonitor(this).also { it.start() }
        runHeuristicAnalysis()
        scheduleAnalysis()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        return START_STICKY
    }

    private fun scheduleAnalysis() {
        handler.removeCallbacks(analysisRunnable)
        handler.postDelayed(analysisRunnable, ANALYSIS_INTERVAL_MS)
    }

    fun explainThreat(threat: com.valente.shieldos.model.Threat): String {
        val severityDesc = when (threat.severity) {
            com.valente.shieldos.model.ThreatSeverity.CRITICAL -> "a critical"
            com.valente.shieldos.model.ThreatSeverity.HIGH -> "a high-severity"
            com.valente.shieldos.model.ThreatSeverity.MEDIUM -> "a medium-severity"
            com.valente.shieldos.model.ThreatSeverity.LOW -> "a low-severity"
        }
        return "Found: ${threat.title} in ${threat.appName} (${threat.packageName}). " +
            "This is $severityDesc threat. ${threat.explanation}"
    }

    fun suggestAction(threat: com.valente.shieldos.model.Threat): String {
        return when (threat.severity) {
            com.valente.shieldos.model.ThreatSeverity.CRITICAL ->
                "URGENT: ${threat.recommendedAction} Uninstall ${threat.appName} immediately via Settings → Apps."
            com.valente.shieldos.model.ThreatSeverity.HIGH -> "Recommended: ${threat.recommendedAction}"
            com.valente.shieldos.model.ThreatSeverity.MEDIUM -> "Suggested: ${threat.recommendedAction}"
            com.valente.shieldos.model.ThreatSeverity.LOW -> "Note: ${threat.recommendedAction}"
        }
    }

    private fun showThreatNotification(threat: com.valente.shieldos.model.Threat) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as android.app.NotificationManager
        val explanation = explainThreat(threat)
        val action = suggestAction(threat)
        val intent = android.content.Intent(this, com.valente.shieldos.MainActivity::class.java)
        val pi = android.app.PendingIntent.getActivity(
            this, threat.id.toInt(), intent,
            android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notif = androidx.core.app.NotificationCompat.Builder(this, CHANNEL_AI_BOT)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Threat: ${threat.title}")
            .setContentText(explanation)
            .setStyle(androidx.core.app.NotificationCompat.BigTextStyle().bigText("$explanation\n\n$action"))
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()
        nm.notify(NOTIFICATION_ID + threat.id.toInt(), notif)
    }

    private fun runHeuristicAnalysis() {
        val monitor = clipboardMonitor ?: return
        lifecycleScope.launch {
            val level = withContext(Dispatchers.IO) {
                try {
                    val accessors = monitor.getRecentClipboardAccessors().toSet()
                    val threatPackages = try {
                        (applicationContext as ShieldOSApplication)
                            .database.threatDao().getActiveThreatPackages().toSet()
                    } catch (e: Exception) {
                        emptySet()
                    }
                    when {
                        // An app with an open threat can also read the clipboard
                        accessors.any { it in threatPackages } -> "HIGH"
                        threatPackages.isNotEmpty() -> "MEDIUM"
                        else -> "LOW"
                    }
                } catch (e: Exception) {
                    currentRiskLevel
                }
            }
            currentRiskLevel = level
            updateNotification()
        }
    }

    private fun updateNotification() {
        try {
            getSystemService(NotificationManager::class.java)
                ?.notify(NOTIFICATION_ID, buildNotification())
        } catch (e: Exception) { /* POST_NOTIFICATIONS not granted */ }
    }

    private fun createNotificationChannel() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val channel = NotificationChannel(
                    CHANNEL_AI_BOT, "Templar AI Bot", NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "On-device behaviour analysis"
                    setShowBadge(false)
                }
                getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
            }
        } catch (e: Exception) { /* ignore */ }
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 2,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_AI_BOT)
            .setContentTitle("🤖 Templar AI Bot — Watching")
            .setContentText("Risk Level: $currentRiskLevel")
            .setSmallIcon(R.drawable.ic_shield)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    // Android 15+ limits dataSync foreground services to 6h/day; stop cleanly instead of crashing
    override fun onTimeout(startId: Int, fgsType: Int) {
        stopSelf()
    }

    override fun onDestroy() {
        handler.removeCallbacks(analysisRunnable)
        clipboardMonitor?.stop()
        clipboardMonitor = null
        super.onDestroy()
    }
}
