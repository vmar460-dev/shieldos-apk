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
    private var wifiGuard: WifiGuardService? = null

    private val analysisRunnable = object : Runnable {
        override fun run() {
            runHeuristicAnalysis()
            runExfiltrationCheck()
            runForensicPortScan()   // v10.0.0
            gcStaleThreatData()     // v10.0.0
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
        runExfiltrationCheck()
        scheduleAnalysis()
        registerWifiGuard()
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

    /** Walks every installed app, so keep it off the main thread. */
    private fun runExfiltrationCheck() {
        lifecycleScope.launch(Dispatchers.IO) {
            try { checkExfiltration() } catch (e: Exception) { /* best-effort */ }
        }
    }

    private fun checkExfiltration() {
        val prefs = androidx.preference.PreferenceManager.getDefaultSharedPreferences(this)
        if (!prefs.getBoolean("exfiltration_detection_enabled", true)) return
        val pm = packageManager
        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            try {
                val uid = app.uid
                val txBytes = android.net.TrafficStats.getUidTxBytes(uid)
                if (txBytes <= 0) continue
                val baselineKey = "exfil_baseline_${app.packageName}"
                val baseline = prefs.getLong(baselineKey, -1L)
                if (baseline < 0) {
                    prefs.edit().putLong(baselineKey, txBytes).apply()
                    continue
                }
                val uploaded = txBytes - baseline
                val avgDaily = if (baseline > 0) baseline / 7 else 1L
                if (uploaded > avgDaily * 10 && uploaded > 10 * 1024 * 1024) {
                    val mb = uploaded / (1024 * 1024)
                    val appLabel = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                    lifecycleScope.launch {
                        try {
                            val db = (applicationContext as com.valente.shieldos.ShieldOSApplication).database
                            db.threatDao().insert(
                                com.valente.shieldos.model.Threat(
                                    packageName = app.packageName,
                                    appName = appLabel,
                                    severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                                    title = "Unusual data upload: $appLabel",
                                    explanation = "$appLabel sent ${mb}MB — 10x more than its daily average. Possible data exfiltration.",
                                    recommendedAction = "Review $appLabel and consider blocking its network access in Firewall."
                                ).toEntity()
                            )
                        } catch (e: Exception) { /* ignore */ }
                    }
                }
                prefs.edit().putLong(baselineKey, (baseline + txBytes) / 2).apply()
            } catch (e: Exception) { /* skip */ }
        }
    }

    // ── v10.0.0: ADB & Forensic Port Scanner ─────────────────────────────────

    private fun runForensicPortScan() {
        val prefs = androidx.preference.PreferenceManager.getDefaultSharedPreferences(this)
        if (!prefs.getBoolean("adb_forensic_port_monitor", true)) return

        lifecycleScope.launch(Dispatchers.IO) {
            try { scanForensicPorts() } catch (e: Exception) { /* best-effort */ }
        }
    }

    private fun scanForensicPorts() {
        // Ports used by common forensic / extraction tools
        val forensicPorts = mapOf(
            27042 to "Frida instrumentation server",
            27043 to "Frida agent listener",
            5555  to "ADB TCP/IP mode",
            5037  to "ADB host daemon",
            7777  to "Common extraction port",
            8888  to "Common extraction port"
        )

        val openPorts = mutableListOf<Pair<Int, String>>()

        for ((port, label) in forensicPorts) {
            try {
                val socket = java.net.Socket()
                socket.connect(java.net.InetSocketAddress("127.0.0.1", port), 400)
                socket.close()
                openPorts += port to label
            } catch (e: Exception) { /* closed — expected */ }
        }

        // Also check SystemProperties for ADB TCP port via reflection
        try {
            val method = Class.forName("android.os.SystemProperties")
                .getMethod("get", String::class.java, String::class.java)
            val adbTcpPort = method.invoke(null, "service.adb.tcp.port", "") as String
            if (adbTcpPort.isNotEmpty() && adbTcpPort != "-1" && adbTcpPort != "0") {
                openPorts += adbTcpPort.toInt() to "ADB TCP port (service.adb.tcp.port=$adbTcpPort)"
            }
        } catch (e: Exception) { /* reflection unavailable */ }

        if (openPorts.isNotEmpty()) {
            val labels = openPorts.joinToString(", ") { (port, label) -> "$label (port $port)" }
            lifecycleScope.launch {
                try {
                    val db = (applicationContext as com.valente.shieldos.ShieldOSApplication).database
                    db.threatDao().insert(
                        com.valente.shieldos.model.Threat(
                            packageName = "system",
                            appName = "ADB/Forensic Port",
                            severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                            title = "Forensic port open: possible remote extraction active",
                            explanation = "Open forensic ports detected: $labels. These ports are used by digital forensics tools to access and extract device data remotely.",
                            recommendedAction = "Disable ADB in Developer Options → USB debugging. Reboot the device to clear active Frida sessions."
                        ).toEntity()
                    )
                } catch (e: Exception) { /* ignore */ }
            }
        }
    }

    // ── v10.0.0: Garbage collect stale cached threat data (>10 min old) ──────

    private fun gcStaleThreatData() {
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val db = (applicationContext as com.valente.shieldos.ShieldOSApplication).database
                val tenMinutesAgo = System.currentTimeMillis() - 10 * 60 * 1000L
                // Delete transient / AI-bot-inserted threats older than 10 min
                // that haven't been acknowledged by the user.
                db.threatDao().deleteTransientBefore(tenMinutesAgo)
            } catch (e: Exception) { /* best-effort */ }
        }
    }

    /**
     * Wi-Fi state broadcasts are not delivered to manifest receivers on Android 8+,
     * so the guard is also registered here while the service is alive.
     */
    private fun registerWifiGuard() {
        if (wifiGuard != null) return
        try {
            val receiver = WifiGuardService()
            val filter = android.content.IntentFilter().apply {
                addAction(android.net.wifi.WifiManager.NETWORK_STATE_CHANGED_ACTION)
                addAction(android.net.wifi.WifiManager.WIFI_STATE_CHANGED_ACTION)
            }
            androidx.core.content.ContextCompat.registerReceiver(
                this, receiver, filter, androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED
            )
            wifiGuard = receiver
        } catch (e: Exception) { /* ignore */ }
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

    // Android 15+ limits dataSync foreground services to 6h/day; restart instead of dying
    override fun onTimeout(startId: Int, fgsType: Int) {
        // Schedule a restart before we stop, so the service comes back immediately
        val restartIntent = Intent(this, LocalAIBotService::class.java)
        val pi = android.app.PendingIntent.getService(
            this, 0, restartIntent,
            android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
        )
        val am = getSystemService(Context.ALARM_SERVICE) as android.app.AlarmManager
        am.set(android.app.AlarmManager.ELAPSED_REALTIME_WAKEUP,
            android.os.SystemClock.elapsedRealtime() + 2000L, pi)
        stopSelf(startId)
    }

    override fun onDestroy() {
        handler.removeCallbacks(analysisRunnable)
        clipboardMonitor?.stop()
        clipboardMonitor = null
        wifiGuard?.let { try { unregisterReceiver(it) } catch (e: Exception) { /* ignore */ } }
        wifiGuard = null
        super.onDestroy()
    }
}
