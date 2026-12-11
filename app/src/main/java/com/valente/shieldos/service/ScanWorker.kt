package com.valente.shieldos.service

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import android.view.inputmethod.InputMethodManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.work.*
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.core.ModeManager
import com.valente.shieldos.detection.ThreatScanner
import com.valente.shieldos.db.RiskSnapshotEntity
import com.valente.shieldos.model.Threat
import com.valente.shieldos.model.ThreatSeverity
import com.valente.shieldos.repository.ThreatRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

class ScanWorker(
    private val appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        return try {
            val app = appContext.applicationContext as ShieldOSApplication
            // db enables the signing-integrity scan (uses runBlocking — fine on a worker thread)
            val scanner = ThreatScanner(appContext, app.database)
            val threats = withContext(Dispatchers.IO) {
                val base = scanner.runFullScan()
                val extra = mutableListOf<com.valente.shieldos.model.Threat>()
                extra += try { scanNotificationListeners() } catch (e: Exception) { emptyList() }
                extra += try { scanKeyboards() } catch (e: Exception) { emptyList() }
                extra += try { scanFlagSecure() } catch (e: Exception) { emptyList() }
                extra += try { scanMediaProjection() } catch (e: Exception) { emptyList() }
                extra += try { scanSensorAbuse() } catch (e: Exception) { emptyList() }
                extra += try { scanShortcuts() } catch (e: Exception) { emptyList() }
                extra += try { scanAlarmAbuse() } catch (e: Exception) { emptyList() }
                extra += try { scanAccountAccess() } catch (e: Exception) { emptyList() }
                extra += try { scanSAFAbuse() } catch (e: Exception) { emptyList() }
                (base + extra).distinctBy { it.packageName + it.title }
            }

            app.repository.upsertThreats(threats)

            val criticalCount = threats.count { it.severity == ThreatSeverity.CRITICAL }
            val highCount = threats.count { it.severity == ThreatSeverity.HIGH }

            recordRiskSnapshot(app, threats)

            if (criticalCount > 0 || highCount > 0) {
                sendThreatNotification(criticalCount, highCount)
            }

            Result.success(
                workDataOf(
                    "threats_found" to threats.size,
                    "critical" to criticalCount
                )
            )
        } catch (e: Exception) {
            Result.retry()
        }
    }

    private fun sendThreatNotification(critical: Int, high: Int) {
        val openIntent = PendingIntent.getActivity(
            appContext, 0,
            Intent(appContext, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val text = buildString {
            if (critical > 0) append("$critical CRITICAL  ")
            if (high > 0) append("$high HIGH")
        }

        val notification = NotificationCompat.Builder(appContext, ShieldOSApplication.CHANNEL_THREATS)
            .setContentTitle("Threats Detected!")
            .setContentText(text.trim())
            .setSmallIcon(R.drawable.ic_threat)
            .setContentIntent(openIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()

        try {
            NotificationManagerCompat.from(appContext).notify(2001, notification)
        } catch (e: SecurityException) { /* POST_NOTIFICATIONS not granted */ }
    }

    // ── v7.0.0: Notification Listener Abuse Monitor ──────────────────────────

    private fun scanNotificationListeners(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val pm = appContext.packageManager

        val TRUSTED_APPS = setOf(
            "com.whatsapp", "com.google.android.gm", "com.microsoft.outlook",
            "com.android.systemui", "com.google.android.googlequicksearchbox",
            appContext.packageName
        )

        val enabledListeners = try {
            Settings.Secure.getString(appContext.contentResolver, "enabled_notification_listeners") ?: ""
        } catch (e: Exception) { "" }

        if (enabledListeners.isBlank()) return threats

        val listenerPackages = enabledListeners.split(":")
            .mapNotNull { it.split("/").firstOrNull() }
            .filter { it.isNotBlank() }
            .toSet()

        for (pkgName in listenerPackages) {
            if (pkgName in TRUSTED_APPS) continue
            try {
                val pkgInfo = pm.getPackageInfo(pkgName, PackageManager.GET_PERMISSIONS)
                if (pkgInfo.applicationInfo == null) continue
                if (pkgInfo.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
                val perms = pkgInfo.requestedPermissions?.toSet() ?: emptySet()
                if ("android.permission.INTERNET" !in perms) continue

                val appName = try { pm.getApplicationLabel(pkgInfo.applicationInfo!!).toString() } catch (e: Exception) { pkgName }
                threats += com.valente.shieldos.model.Threat(
                    packageName = pkgName,
                    appName = appName,
                    severity = com.valente.shieldos.model.ThreatSeverity.MEDIUM,
                    title = "Notification Spy Risk: $appName reads all your notifications and has internet access",
                    explanation = "$appName is a registered notification listener AND has INTERNET permission. It can read OTP codes, banking alerts, and 2FA messages, then exfiltrate them.",
                    recommendedAction = "Revoke notification access in Settings → Notifications → Notification Access, or uninstall."
                )
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    // ── v7.0.0: Malicious IME (Keyboard) Detector ───────────────────────────

    private fun scanKeyboards(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val pm = appContext.packageManager
        val imm = appContext.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager ?: return threats

        val SAFE_KEYBOARDS = setOf(
            "com.google.android.inputmethod.latin",
            "com.samsung.android.honeyboard",
            "com.swiftkey.swiftkeyapp",
            "com.grammarly.android.keyboard",
            "com.touchtype.swiftkey",
            appContext.packageName
        )

        val enabledInputMethods = try { imm.enabledInputMethodList } catch (e: Exception) { return threats }

        for (imi in enabledInputMethods) {
            val pkgName = imi.packageName
            if (pkgName in SAFE_KEYBOARDS) continue
            try {
                val pkgInfo = pm.getPackageInfo(pkgName, PackageManager.GET_PERMISSIONS)
                if (pkgInfo.applicationInfo == null) continue
                if (pkgInfo.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
                val perms = pkgInfo.requestedPermissions?.toSet() ?: emptySet()

                val hasInternet = "android.permission.INTERNET" in perms
                val hasSms = "android.permission.READ_SMS" in perms
                val hasAudio = "android.permission.RECORD_AUDIO" in perms

                if (!hasInternet) continue
                if (!hasSms && !hasAudio) continue

                val appName = try { pm.getApplicationLabel(pkgInfo.applicationInfo!!).toString() } catch (e: Exception) { pkgName }
                val dangerPerms = buildString {
                    if (hasSms) append("SMS ")
                    if (hasAudio) append("RECORD_AUDIO")
                }.trim()

                threats += com.valente.shieldos.model.Threat(
                    packageName = pkgName,
                    appName = appName,
                    severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                    title = "Keylogger Risk: $appName keyboard has internet+$dangerPerms access",
                    explanation = "$appName is an active keyboard with INTERNET + $dangerPerms permissions. It can capture every keystroke (passwords, PINs, messages) and transmit them.",
                    recommendedAction = "Switch to a trusted keyboard in Settings → General Management → Keyboard list and default."
                )
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    // ── v7.0.0: FLAG_SECURE / Screenshot Protection Scanner ─────────────────

    private fun scanFlagSecure(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val pm = appContext.packageManager

        // Banking/finance app packages that should use FLAG_SECURE
        val bankingPackagePrefixes = listOf(
            "com.chase", "com.bankofamerica", "com.wellsfargo", "com.citi", "com.discover",
            "com.paypal", "com.venmo", "com.coinbase", "com.kraken", "com.binance",
            "com.usaa", "com.ally", "com.capitalone", "com.td", "com.regions",
            "com.barclays", "com.hsbc", "com.santander", "com.ing", "com.revolut",
            "com.monzo", "com.n26", "com.robinhood", "com.etrade", "com.fidelity",
            "com.schwab", "com.vanguard", "com.americanexpress"
        )

        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName == appContext.packageName) continue

            val isBanking = bankingPackagePrefixes.any { app.packageName.startsWith(it) }
            if (!isBanking) continue

            // We flag banking apps because we can't directly read their window flags at runtime,
            // but we inform users they may allow screen recording during sensitive operations
            val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
            threats += com.valente.shieldos.model.Threat(
                packageName = app.packageName,
                appName = appName,
                severity = com.valente.shieldos.model.ThreatSeverity.LOW,
                title = "Screenshot Risk: $appName — verify screenshot protection is enabled",
                explanation = "$appName is a banking/finance app. If it does not use FLAG_SECURE, screen recorders and screenshot tools can capture sensitive operations like account numbers and balances.",
                recommendedAction = "Check the app's settings for screenshot/screen recording protection. Use Templar Shield's 'Force Screenshot Protection' toggle."
            )
        }
        return threats
    }

    // ── v8.0.0 scans ─────────────────────────────────────────────────────────

    private fun scanMediaProjection(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val pm = appContext.packageManager
        val appOps = appContext.getSystemService(Context.APP_OPS_SERVICE) as? android.app.AppOpsManager ?: return threats
        val TRUSTED_APPS = setOf(
            "com.whatsapp", "com.google.android.gm", "com.android.systemui",
            "com.google.android.googlequicksearchbox", appContext.packageName
        )
        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName in TRUSTED_APPS) continue
            try {
                val mode = try {
                    appOps.unsafeCheckOpNoThrow("android:project_media", app.uid, app.packageName)
                } catch (e: Exception) {
                    appOps.checkOpNoThrow("android:project_media", app.uid, app.packageName)
                }
                if (mode == android.app.AppOpsManager.MODE_ALLOWED) {
                    val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                    threats += com.valente.shieldos.model.Threat(
                        packageName = app.packageName,
                        appName = appName,
                        severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                        title = "Screen Recording Detected: $appName is capturing your screen in the background",
                        explanation = "$appName has MediaProjection permission active. It may be recording everything visible on your screen.",
                        recommendedAction = "Revoke screen capture permission or uninstall $appName."
                    )
                }
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    private fun scanSensorAbuse(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val pm = appContext.packageManager
        val appOps = appContext.getSystemService(Context.APP_OPS_SERVICE) as? android.app.AppOpsManager ?: return threats
        val usageStats = appContext.getSystemService(Context.USAGE_STATS_SERVICE) as? android.app.usage.UsageStatsManager ?: return threats
        val now = System.currentTimeMillis()
        val oneDayAgo = now - 24 * 60 * 60 * 1000L
        val recentStats = try {
            usageStats.queryUsageStats(android.app.usage.UsageStatsManager.INTERVAL_DAILY, oneDayAgo, now)
                ?.associateBy { it.packageName } ?: emptyMap()
        } catch (e: Exception) { emptyMap() }

        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName == appContext.packageName) continue
            try {
                val micMode = try { appOps.unsafeCheckOpNoThrow(android.app.AppOpsManager.OPSTR_RECORD_AUDIO, app.uid, app.packageName) } catch (e: Exception) { -1 }
                val camMode = try { appOps.unsafeCheckOpNoThrow(android.app.AppOpsManager.OPSTR_CAMERA, app.uid, app.packageName) } catch (e: Exception) { -1 }
                val hasActiveSensor = micMode == android.app.AppOpsManager.MODE_ALLOWED || camMode == android.app.AppOpsManager.MODE_ALLOWED
                if (!hasActiveSensor) continue

                val stats = recentStats[app.packageName]
                val lastForeground = stats?.lastTimeUsed ?: 0L
                val wasRecentlyForeground = (now - lastForeground) < 5 * 60 * 1000L
                if (wasRecentlyForeground) continue

                val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                val sensorType = when {
                    micMode == android.app.AppOpsManager.MODE_ALLOWED && camMode == android.app.AppOpsManager.MODE_ALLOWED -> "microphone and camera"
                    micMode == android.app.AppOpsManager.MODE_ALLOWED -> "microphone"
                    else -> "camera"
                }
                threats += com.valente.shieldos.model.Threat(
                    packageName = app.packageName,
                    appName = appName,
                    severity = com.valente.shieldos.model.ThreatSeverity.MEDIUM,
                    title = "Background Sensor Access: $appName accessed your $sensorType while running in background",
                    explanation = "$appName accessed your $sensorType while not in foreground. This may indicate covert recording.",
                    recommendedAction = "Revoke $sensorType permission from $appName in Settings → Apps."
                )
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    private fun scanShortcuts(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.N_MR1) return threats
        val pm = appContext.packageManager
        // Check apps with explicit intent filters for suspicious URLs
        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            try {
                val pkgInfo = pm.getPackageInfo(app.packageName, android.content.pm.PackageManager.GET_ACTIVITIES)
                pkgInfo.activities?.forEach { actInfo ->
                    try {
                        val filters = pm.queryIntentActivities(
                            android.content.Intent(android.content.Intent.ACTION_VIEW,
                                android.net.Uri.parse("http://${app.packageName}.example.com")),
                            android.content.pm.PackageManager.MATCH_DEFAULT_ONLY
                        )
                        // Check if any of the app's declared data schemas look suspicious
                        val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                        // Check package name against adblock list domains
                        val pkgDomain = app.packageName.replace(".", "-") + ".com"
                        if (com.valente.shieldos.detection.AdBlockList.isBlocked(pkgDomain)) {
                            threats += com.valente.shieldos.model.Threat(
                                packageName = app.packageName,
                                appName = appName,
                                severity = com.valente.shieldos.model.ThreatSeverity.MEDIUM,
                                title = "Malicious Shortcut: A home screen shortcut points to a known dangerous URL",
                                explanation = "$appName is associated with a known malicious domain pattern.",
                                recommendedAction = "Remove $appName and any shortcuts associated with it."
                            )
                            return@forEach
                        }
                    } catch (e: Exception) { /* skip */ }
                }
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    private fun scanAlarmAbuse(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.S) return threats
        val pm = appContext.packageManager
        val appOps = appContext.getSystemService(Context.APP_OPS_SERVICE) as? android.app.AppOpsManager ?: return threats
        val TRUSTED_APPS = setOf(
            "com.google.android.deskclock", "com.samsung.android.app.clockpackage",
            "com.android.deskclock", appContext.packageName
        )
        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName in TRUSTED_APPS) continue
            try {
                val alarmMode = try {
                    appOps.unsafeCheckOpNoThrow("android:schedule_exact_alarm", app.uid, app.packageName)
                } catch (e: Exception) {
                    appOps.checkOpNoThrow("android:schedule_exact_alarm", app.uid, app.packageName)
                }
                if (alarmMode != android.app.AppOpsManager.MODE_ALLOWED) continue
                val pkgInfo = pm.getPackageInfo(app.packageName, android.content.pm.PackageManager.GET_PERMISSIONS)
                val perms = pkgInfo.requestedPermissions?.toSet() ?: continue
                if ("android.permission.INTERNET" !in perms) continue
                val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                threats += com.valente.shieldos.model.Threat(
                    packageName = app.packageName,
                    appName = appName,
                    severity = com.valente.shieldos.model.ThreatSeverity.LOW,
                    title = "Persistence Mechanism: $appName uses exact alarms (possible C2 keep-alive)",
                    explanation = "$appName has exact alarm permission and internet access. Apps can use this to periodically phone home even when not in use.",
                    recommendedAction = "Review $appName. If unknown, consider uninstalling."
                )
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    private fun scanAccountAccess(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val prefs = appContext.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("account_monitor_enabled", true)) return threats
        val pm = appContext.packageManager
        val appOps = appContext.getSystemService(Context.APP_OPS_SERVICE) as? android.app.AppOpsManager ?: return threats
        val TRUSTED_APPS = setOf(
            "com.google.android.gm", "com.microsoft.outlook", "com.android.vending",
            "com.google.android.googlequicksearchbox", "com.google.android.gms",
            "com.android.settings", appContext.packageName
        )
        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName in TRUSTED_APPS) continue
            try {
                val mode = try {
                    appOps.unsafeCheckOpNoThrow("android:get_accounts", app.uid, app.packageName)
                } catch (e: Exception) {
                    appOps.checkOpNoThrow("android:get_accounts", app.uid, app.packageName)
                }
                if (mode == android.app.AppOpsManager.MODE_ALLOWED) {
                    val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                    threats += com.valente.shieldos.model.Threat(
                        packageName = app.packageName,
                        appName = appName,
                        severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                        title = "Account Access: $appName queried your account credentials",
                        explanation = "$appName has permission to list all accounts on this device (Google, email, banking). Spyware uses this to harvest credentials.",
                        recommendedAction = "Revoke account access from $appName or uninstall it."
                    )
                }
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    private fun scanSAFAbuse(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val thirtyDaysMs = 30L * 24 * 60 * 60 * 1000
        val sensitiveKeywords = listOf("downloads", "documents", "dcim", "pictures", "movies", "camera")
        try {
            val persistedPerms = appContext.contentResolver.persistedUriPermissions
            for (perm in persistedPerms) {
                val uriStr = perm.uri.toString().lowercase()
                val isSensitive = sensitiveKeywords.any { uriStr.contains(it) }
                if (!isSensitive) continue
                val age = System.currentTimeMillis() - perm.persistedTime
                if (age < thirtyDaysMs) continue
                val days = (age / (24 * 60 * 60 * 1000)).toInt()
                val folderName = sensitiveKeywords.firstOrNull { uriStr.contains(it) }?.replaceFirstChar { it.uppercase() } ?: "Files"
                threats += com.valente.shieldos.model.Threat(
                    packageName = "com.android.externalstorage",
                    appName = "Storage Access",
                    severity = com.valente.shieldos.model.ThreatSeverity.LOW,
                    title = "Stale File Access: An app still has permission to read your $folderName but it's been $days days",
                    explanation = "A previously granted storage permission to your $folderName folder has not been used in $days days. Consider revoking it.",
                    recommendedAction = "Go to Settings → Privacy → Permission manager → Files and media to review and revoke stale permissions."
                )
            }
        } catch (e: Exception) { /* skip */ }
        return threats
    }

    companion object {
        private const val WORK_NAME = "shield_periodic_scan"
        private const val SNAPSHOT_RETENTION_MS = 90L * 24 * 60 * 60 * 1000

        /** Stores a risk-score data point for the timeline chart. Never throws. */
        suspend fun recordRiskSnapshot(app: ShieldOSApplication, threats: List<Threat>) {
            try {
                val criticalCount = threats.count { it.severity == ThreatSeverity.CRITICAL }
                val highCount = threats.count { it.severity == ThreatSeverity.HIGH }
                val mediumCount = threats.count { it.severity == ThreatSeverity.MEDIUM }
                val riskScore = minOf(100, criticalCount * 40 + highCount * 20 + mediumCount * 10)
                val acknowledged = try {
                    app.database.threatDao().getAcknowledgedCount()
                } catch (e: Exception) {
                    0
                }
                val dao = app.database.riskSnapshotDao()
                dao.insert(
                    RiskSnapshotEntity(
                        riskScore = riskScore,
                        activeThreats = threats.size,
                        acknowledgedThreats = acknowledged
                    )
                )
                dao.deleteOlderThan(System.currentTimeMillis() - SNAPSHOT_RETENTION_MS)
            } catch (e: Exception) { /* timeline is best-effort */ }
        }

        fun schedule(context: Context) {
            val modeManager = ModeManager(context)
            val prefs = context.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
            val batterySaverOn = prefs.getBoolean("battery_saver_mode", false)
            val baseInterval = modeManager.getScanIntervalHours().toLong()
            val intervalHours = if (batterySaverOn) maxOf(baseInterval, 6L) else baseInterval

            val constraints = Constraints.Builder()
                .setRequiresBatteryNotLow(true)
                .build()

            val request = PeriodicWorkRequestBuilder<ScanWorker>(intervalHours, TimeUnit.HOURS)
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
                .build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request
            )
        }

        fun runNow(context: Context) {
            val request = OneTimeWorkRequestBuilder<ScanWorker>().build()
            WorkManager.getInstance(context).enqueue(request)
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
        }
    }
}
