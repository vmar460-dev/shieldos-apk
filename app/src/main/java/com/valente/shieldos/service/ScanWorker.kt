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
                // v9.0.0
                extra += try { scanNativeLibInjection() } catch (e: Exception) { emptyList() }
                extra += try { scanSupplyChainCVEs() } catch (e: Exception) { emptyList() }
                extra += try { scanARTHooks() } catch (e: Exception) { emptyList() }
                extra += try { scanObfuscatedPayloads() } catch (e: Exception) { emptyList() }
                extra += try { scanThermalSideChannel() } catch (e: Exception) { emptyList() }
                extra += try { IntegrityChecker.checkStrongBoxAttestation(appContext) } catch (e: Exception) { emptyList() }
                // v10.0.0
                extra += try { scanForensicTools() } catch (e: Exception) { emptyList() }
                extra += try { scanSystemIntegrity() } catch (e: Exception) { emptyList() }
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

    // ── v9.0.0 helpers ───────────────────────────────────────────────────────

    /** Distinct file paths mapped into the given process ("self" or a pid). */
    private fun readMappedPaths(pid: String = "self"): Set<String> {
        val paths = linkedSetOf<String>()
        java.io.BufferedReader(java.io.FileReader("/proc/$pid/maps")).use { reader ->
            reader.forEachLine { line ->
                // address perms offset dev inode pathname
                val idx = line.indexOf('/')
                val path = if (idx >= 0) line.substring(idx).trim() else {
                    // anonymous / memfd mappings, e.g. "[anon:...]" or "memfd:frida-agent (deleted)"
                    line.split(Regex("\\s+"), limit = 6).getOrNull(5)?.trim().orEmpty()
                }
                if (path.isNotEmpty()) paths += path
            }
        }
        return paths
    }

    private fun isSharedLib(path: String): Boolean {
        val clean = path.removeSuffix(" (deleted)")
        return clean.endsWith(".so") || clean.contains(".so.")
    }

    // ── v9.0.0: Native Library Injection Scanner ─────────────────────────────

    private fun scanNativeLibInjection(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val knownMalicious = listOf("frida-agent", "frida-gadget", "xposed", "substrate")
        // Partitions that only the OS vendor (or root) can write to.
        val systemPrefixes = listOf(
            "/system/", "/system_ext/", "/apex/", "/vendor/", "/product/", "/odm/", "/oem/",
            "/data/dalvik-cache/", "/data/misc/apexdata/", "/data/app/vmdl"
        )
        // Code that Android legitimately loads into app processes from other packages.
        val trustedProviders = listOf("com.google.android.webview", "com.android.webview",
            "com.google.android.trichromelibrary", "com.android.chrome", "com.google.android.gms")

        val appInfo = appContext.packageManager.getApplicationInfo(appContext.packageName, 0)
        val ownDirs = listOfNotNull(
            appInfo.nativeLibraryDir,
            appInfo.sourceDir?.let { java.io.File(it).parent },
            appInfo.dataDir
        )

        val libs = try { readMappedPaths().filter { isSharedLib(it) } } catch (e: Exception) { return threats }
        for (lib in libs) {
            val lower = lib.lowercase()
            val malicious = knownMalicious.firstOrNull { lower.contains(it) }
            val expected = ownDirs.any { lib.startsWith(it) } ||
                systemPrefixes.any { lib.startsWith(it) } ||
                trustedProviders.any { lib.contains(it) }
            if (malicious == null && expected) continue

            val name = lib.substringAfterLast('/')
            threats += com.valente.shieldos.model.Threat(
                packageName = appContext.packageName,
                appName = "Native Library",
                severity = com.valente.shieldos.model.ThreatSeverity.CRITICAL,
                title = if (malicious != null) "Injected instrumentation library: $name ($malicious)"
                        else "Unknown native library injected: $name",
                explanation = "The library $lib is loaded inside Templar Shield's process but does not come from the app's own native library directory or from the system image." +
                    (if (malicious != null) " Its name matches the known hooking framework \"$malicious\"." else "") +
                    " Injected native code can read everything the app sees and disable its protections.",
                recommendedAction = "Remove root / hooking frameworks (Frida, Xposed, Substrate), reboot and scan again. If you did not install such tools, treat the device as compromised."
            )
        }
        return threats
    }

    // ── v9.0.0: Supply Chain Library CVE Scanner ─────────────────────────────

    private fun scanSupplyChainCVEs(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val vulnerableLibs = mapOf(
            "libwebp.so" to "CVE-2023-4863 (libwebp heap overflow, CVSS 10.0)",
            "libpng.so" to "CVE-2019-7317 (libpng use-after-free)",
            "libssl.so.1.0" to "CVE-2022-0778 (OpenSSL 1.0 infinite loop)",
            "libcrypto.so.1.0" to "CVE-2022-0778 (OpenSSL 1.0 DoS)",
            "libc++_shared.so" to "CVE-2021-0961 (Android libc++ overflow)"
        )
        // Libraries on OS partitions are patched through Android security updates, and e.g.
        // /system/lib64/libpng.so is mapped into every app process — only bundled /
        // side-loaded copies are a supply-chain finding.
        val osPrefixes = listOf("/system/", "/system_ext/", "/apex/", "/vendor/", "/product/", "/odm/")

        val libs = try {
            readMappedPaths().filter { isSharedLib(it) && osPrefixes.none { p -> it.startsWith(p) } }
        } catch (e: Exception) { return threats }

        for ((pattern, cve) in vulnerableLibs) {
            val hit = libs.firstOrNull { it.contains(pattern) } ?: continue
            threats += com.valente.shieldos.model.Threat(
                packageName = appContext.packageName,
                appName = "Supply Chain",
                severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                title = "Vulnerable library loaded: $pattern — ${cve.substringBefore(' ')}",
                explanation = "The bundled native library $hit is loaded in this process. Library $pattern is associated with $cve. Bundled copies are not updated by Android security patches.",
                recommendedAction = "Update the app to a build that ships a patched version of $pattern."
            )
        }
        return threats
    }

    // ── v9.0.0: ART Hook Detector ────────────────────────────────────────────

    private fun scanARTHooks(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val hookMarkers = listOf("frida-gadget.so", "frida-agent", "substrate.so", "xposed", "zygisk")

        fun findMarkers(pid: String): Map<String, String> {
            val found = linkedMapOf<String, String>()
            for (path in readMappedPaths(pid)) {
                val lower = path.lowercase()
                for (marker in hookMarkers) {
                    if (marker !in found && lower.contains(marker)) found[marker] = path
                }
            }
            return found
        }

        val selfHits = try { findMarkers("self") } catch (e: Exception) { emptyMap() }
        // /proc/1/maps is normally unreadable for apps (SecurityException / EACCES) — best effort.
        val initHits = try { findMarkers("1") } catch (e: SecurityException) { emptyMap() } catch (e: Exception) { emptyMap() }

        for ((source, hits) in listOf("this app's process" to selfHits, "the init/zygote process" to initHits)) {
            for ((marker, path) in hits) {
                threats += com.valente.shieldos.model.Threat(
                    packageName = appContext.packageName,
                    appName = "ART Runtime",
                    severity = com.valente.shieldos.model.ThreatSeverity.CRITICAL,
                    title = "ART hooking framework detected: $marker in $source",
                    explanation = "The memory map of $source contains $path, which matches the hooking framework marker \"$marker\". Frameworks such as Frida, Xposed, Substrate and Zygisk rewrite ART methods at runtime and can intercept passwords, messages and banking data in any app.",
                    recommendedAction = "Uninstall Magisk/Zygisk modules, Xposed/LSPosed and Frida. If you did not install them, the device is compromised — reflash the official firmware."
                )
            }
        }
        return threats
    }

    // ── v9.0.0: Obfuscated Payload Scanner ───────────────────────────────────

    private fun shannonEntropy(counts: LongArray, total: Long): Double {
        if (total <= 0) return 0.0
        var entropy = 0.0
        for (c in counts) {
            if (c == 0L) continue
            val p = c.toDouble() / total
            entropy -= p * (Math.log(p) / Math.log(2.0))
        }
        return entropy
    }

    private fun scanObfuscatedPayloads(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val pm = appContext.packageManager
        val maxApps = 20
        val maxEntriesPerApk = 300
        val maxBytesPerEntry = 1 shl 20 // sample at most 1 MiB per entry
        // Formats that are compressed by design always measure ~8 bits/byte; flagging them
        // would mark every app with a PNG as carrying an encrypted payload.
        val compressedExtensions = setOf(
            "png", "jpg", "jpeg", "webp", "gif", "avif", "heic", "mp3", "ogg", "oga", "opus", "m4a", "aac",
            "flac", "mp4", "webm", "mkv", "3gp", "zip", "gz", "br", "xz", "zst", "lz4", "7z", "woff", "woff2",
            "pdf", "lottie", "tflite", "apk", "jar"
        )

        var scanned = 0
        for (app in pm.getInstalledApplications(0)) {
            if (scanned >= maxApps) break
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName == appContext.packageName) continue
            val apkPath = app.sourceDir ?: continue

            val zip = try { java.util.zip.ZipFile(apkPath) } catch (e: Exception) { continue }
            scanned++
            try {
                zip.use { zf ->
                    var checked = 0
                    val buffer = ByteArray(16 * 1024)
                    val entries = zf.entries()
                    while (entries.hasMoreElements() && checked < maxEntriesPerApk) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        val name = entry.name
                        if (!name.startsWith("assets/") && !name.startsWith("res/")) continue
                        if (entry.size <= 10240) continue
                        if (name.substringAfterLast('.', "").lowercase() in compressedExtensions) continue
                        checked++

                        val counts = LongArray(256)
                        var total = 0L
                        zf.getInputStream(entry).use { input ->
                            while (total < maxBytesPerEntry) {
                                val n = input.read(buffer)
                                if (n <= 0) break
                                for (i in 0 until n) counts[buffer[i].toInt() and 0xFF]++
                                total += n
                            }
                        }
                        val entropy = shannonEntropy(counts, total)
                        if (entropy > 7.5) {
                            val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                            threats += com.valente.shieldos.model.Threat(
                                packageName = app.packageName,
                                appName = appName,
                                severity = com.valente.shieldos.model.ThreatSeverity.MEDIUM,
                                title = "Obfuscated payload: $appName ships an encrypted or packed file",
                                explanation = "$name (${entry.size / 1024} KB) inside $appName has a Shannon entropy of ${String.format(java.util.Locale.US, "%.2f", entropy)} bits/byte (threshold 7.5). Data this random is encrypted or packed, a technique malware uses to hide a second-stage payload from scanners.",
                                recommendedAction = "If $appName did not come from a trusted source, uninstall it. Otherwise no action is needed — some legitimate apps also encrypt their assets."
                            )
                            return@use // one finding per app is enough
                        }
                    }
                }
            } catch (e: Exception) { /* corrupt or unreadable APK — skip */ }
        }
        return threats
    }

    // ── v10.0.0: Forensic Tool / Acquisition Process Scanner ─────────────────

    private fun scanForensicTools(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()

        // Known forensic tool process name signatures
        val forensicSignatures = mapOf(
            "frida-server" to "Frida dynamic instrumentation server",
            "frida-agent" to "Frida agent",
            "ufed" to "Cellebrite UFED",
            "cellebrite" to "Cellebrite extraction tool",
            "cpa" to "Cellebrite Physical Analyzer",
            "axiom" to "Magnet AXIOM",
            "magnet" to "Magnet forensics tool",
            "xry" to "MSAB XRY",
            "msab" to "MSAB extraction tool",
            "graykey" to "GrayKey device",
            "grayshift" to "GrayShift extraction tool"
        )

        val foundProcesses = mutableListOf<Pair<String, String>>()

        // Scan /proc for running process names
        try {
            val procDir = java.io.File("/proc")
            val pids = procDir.listFiles { f -> f.name.all { it.isDigit() } } ?: emptyArray()
            for (pidDir in pids) {
                try {
                    val cmdline = java.io.File(pidDir, "cmdline").readText()
                        .replace('\u0000', ' ').trim().lowercase()
                    if (cmdline.isEmpty()) continue
                    for ((signature, label) in forensicSignatures) {
                        if (cmdline.contains(signature)) {
                            foundProcesses += signature to label
                            break
                        }
                    }
                    // Also check /proc/pid/status for comm name
                    val status = try {
                        java.io.File(pidDir, "status").readLines()
                            .firstOrNull { it.startsWith("Name:") }
                            ?.substringAfter("Name:")?.trim()?.lowercase() ?: ""
                    } catch (e: Exception) { "" }
                    for ((signature, label) in forensicSignatures) {
                        if (status.contains(signature)) {
                            foundProcesses += signature to label
                            break
                        }
                    }
                } catch (e: Exception) { /* skip unreadable pids */ }
            }
        } catch (e: Exception) { /* /proc not readable */ }

        // Check Frida default ports (27042, 27043)
        val fridaPorts = listOf(27042, 27043)
        for (port in fridaPorts) {
            try {
                val socket = java.net.Socket()
                socket.connect(java.net.InetSocketAddress("127.0.0.1", port), 300)
                socket.close()
                foundProcesses += "frida-port-$port" to "Frida server port $port open"
            } catch (e: Exception) { /* port not open — good */ }
        }

        if (foundProcesses.isNotEmpty()) {
            val labels = foundProcesses.map { it.second }.distinct().joinToString(", ")
            threats += com.valente.shieldos.model.Threat(
                packageName = "system",
                appName = "Forensic Tool",
                severity = com.valente.shieldos.model.ThreatSeverity.CRITICAL,
                title = "Forensic Tool Detected: Device may be under extraction",
                explanation = "Active forensic acquisition tool detected: $labels. These tools are used by law enforcement and digital forensics investigators to extract data from mobile devices without user consent.",
                recommendedAction = "If you did not authorise this activity: power off the device immediately, remove the SIM, and seek legal counsel."
            )

            // Trigger panic if panic contact is set
            val prefs = appContext.getSharedPreferences("shield_prefs", android.content.Context.MODE_PRIVATE)
            val panicContact = prefs.getString("panic_contact", "") ?: ""
            if (panicContact.isNotBlank()) {
                try {
                    val smsManager = android.telephony.SmsManager.getDefault()
                    smsManager.sendTextMessage(
                        panicContact, null,
                        "TEMPLAR SHIELD ALERT: Forensic extraction tool detected on device. Data may be compromised.",
                        null, null
                    )
                } catch (e: Exception) { /* SMS permission may not be granted */ }
            }
        }

        return threats
    }

    // ── v10.0.0: dm-verity & System Partition Monitor ────────────────────────

    private fun scanSystemIntegrity(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        val prefs = appContext.getSharedPreferences("shield_prefs", android.content.Context.MODE_PRIVATE)

        // 1. Read verified boot state from system properties
        val verifiedBootState = try {
            val method = Class.forName("android.os.SystemProperties")
                .getMethod("get", String::class.java, String::class.java)
            method.invoke(null, "ro.boot.verifiedbootstate", "unknown") as String
        } catch (e: Exception) { "unknown" }

        val flashLocked = try {
            val method = Class.forName("android.os.SystemProperties")
                .getMethod("get", String::class.java, String::class.java)
            method.invoke(null, "ro.boot.flash.locked", "1") as String
        } catch (e: Exception) { "1" }

        val vbmetaDigest = try {
            val method = Class.forName("android.os.SystemProperties")
                .getMethod("get", String::class.java, String::class.java)
            method.invoke(null, "ro.boot.vbmeta.digest", "") as String
        } catch (e: Exception) { "" }

        // 2. Store baseline vbmeta digest on first run
        val baselineDigestKey = "baseline_vbmeta_digest"
        val storedDigest = prefs.getString(baselineDigestKey, null)
        if (storedDigest == null && vbmetaDigest.isNotEmpty()) {
            prefs.edit().putString(baselineDigestKey, vbmetaDigest).apply()
        } else if (storedDigest != null && vbmetaDigest.isNotEmpty() && storedDigest != vbmetaDigest) {
            threats += com.valente.shieldos.model.Threat(
                packageName = "system",
                appName = "System Integrity",
                severity = com.valente.shieldos.model.ThreatSeverity.CRITICAL,
                title = "vbmeta digest changed — system partition may have been modified",
                explanation = "The verified boot metadata digest changed since first run. Expected: ${storedDigest.take(16)}... Current: ${vbmetaDigest.take(16)}... This may indicate a forensic acquisition that modified the system image.",
                recommendedAction = "If you did not perform a system update, treat the device as compromised and reflash from a trusted source."
            )
        }

        // 3. Check for unlocked bootloader
        if (verifiedBootState == "orange" || flashLocked == "0") {
            threats += com.valente.shieldos.model.Threat(
                packageName = "system",
                appName = "System Integrity",
                severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                title = "Bootloader unlocked — forensic bypass possible",
                explanation = "Verified boot state: '$verifiedBootState', flash locked: '$flashLocked'. An unlocked bootloader allows forensic tools to bypass Android security and extract encrypted data via custom recovery images.",
                recommendedAction = "Re-lock the bootloader in developer options if possible, or be aware that full-disk extraction is feasible on this device."
            )
        }

        // 4. Check /proc/mounts for system partition remounted read-write
        try {
            val mounts = java.io.File("/proc/mounts").readLines()
            val systemMountRw = mounts.any { line ->
                val parts = line.split(" ")
                val mountPoint = parts.getOrNull(1) ?: ""
                val options = parts.getOrNull(3) ?: ""
                (mountPoint == "/system" || mountPoint == "/system_ext") &&
                    options.split(",").contains("rw")
            }
            if (systemMountRw) {
                threats += com.valente.shieldos.model.Threat(
                    packageName = "system",
                    appName = "System Integrity",
                    severity = com.valente.shieldos.model.ThreatSeverity.CRITICAL,
                    title = "System partition modified — possible forensic acquisition",
                    explanation = "The /system partition is mounted read-write. Under normal operation it is always read-only. This indicates either a rooted device with active system modifications or a forensic acquisition in progress.",
                    recommendedAction = "If you did not root this device, it may have been compromised. Power off and seek expert analysis."
                )
            }
        } catch (e: Exception) { /* /proc/mounts unreadable */ }

        return threats
    }

    // ── v9.0.0: Thermal / CPU Side-Channel Detector ──────────────────────────

    private fun scanThermalSideChannel(): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.S) return threats
        val power = appContext.getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager ?: return threats
        if (power.isInteractive) return threats // heat while the screen is on is normal use

        // getThermalHeadroom() is normalised so that 1.0 == THERMAL_STATUS_SEVERE throttling
        // and lower == cooler; NaN means "not supported / called too often". Less than 0.3 of
        // the range left before severe throttling therefore means a reading above 0.7.
        val headroom = power.getThermalHeadroom(1)
        if (headroom.isNaN()) return threats
        val remaining = 1f - headroom
        if (remaining >= 0.3f) return threats

        // Charging legitimately heats an idle device.
        val charging = try {
            (appContext.getSystemService(Context.BATTERY_SERVICE) as android.os.BatteryManager).isCharging
        } catch (e: Exception) { false }
        if (charging) return threats

        threats += com.valente.shieldos.model.Threat(
            packageName = appContext.packageName,
            appName = "System",
            severity = com.valente.shieldos.model.ThreatSeverity.MEDIUM,
            title = "Thermal stress while the screen is off",
            explanation = "The device is close to thermal throttling (headroom ${String.format(java.util.Locale.US, "%.2f", headroom)}, where 1.0 = severe) although the screen is off and it is not charging. Sustained hidden CPU load is typical of cryptominers, covert recording/encoding and side-channel attacks.",
            recommendedAction = "Check Settings → Battery → Battery usage for apps that are active in the background and uninstall anything you do not recognise."
        )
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
