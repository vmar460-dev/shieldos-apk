package com.valente.shieldos.detection

import android.content.Context
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ProviderInfo
import androidx.preference.PreferenceManager
import com.valente.shieldos.db.AppSignatureEntity
import com.valente.shieldos.db.ThreatDatabase
import com.valente.shieldos.model.Threat
import com.valente.shieldos.model.ThreatSeverity

/**
 * Orchestrates all detection sub-systems and returns a consolidated threat list.
 */
class ThreatScanner(
    private val context: Context,
    /** Needed for the signing-integrity scan; that scan is skipped when null. */
    private val db: ThreatDatabase? = null
) {

    private val permissionAnalyzer = PermissionAnalyzer(context)
    private val behaviorDetector = AppBehaviorDetector(context)

    /**
     * Well-known legitimate apps that use broad permissions for valid reasons.
     * These are excluded from permission-combo and high-risk-score false positives.
     * Signature database matches still apply (package name must be exact).
     */
    private val TRUSTED_APPS = setOf(
        "com.whatsapp",                        // WhatsApp
        "com.whatsapp.w4b",                    // WhatsApp Business
        "com.amazon.mShop.android.shopping",   // Amazon Shopping
        "com.amazon.avod.thirdpartyclient",    // Amazon Prime Video
        "com.google.android.gm",              // Gmail
        "com.google.android.apps.maps",       // Google Maps
        "com.google.android.youtube",         // YouTube
        "com.google.android.googlequicksearchbox", // Google Search
        "com.facebook.katana",                // Facebook
        "com.instagram.android",              // Instagram
        "com.twitter.android",               // Twitter/X
        "com.snapchat.android",              // Snapchat
        "com.spotify.music",                 // Spotify
        "com.netflix.mediaclient",           // Netflix
        "com.ubercab",                       // Uber
        "com.paypal.android.p2pmobile",      // PayPal
        "com.bankofamerica.digitalbanking",  // Bank of America
        "com.chase.sig.android",             // Chase Bank
        "com.microsoft.teams",               // Microsoft Teams
        "com.microsoft.outlook",             // Outlook
        "com.zoom.videomeetings",            // Zoom
        "com.skype.raider",                  // Skype
        "org.telegram.messenger",            // Telegram
        "com.discord",                       // Discord
        "com.google.android.apps.photos",   // Google Photos
        "com.google.android.dialer",        // Google Phone
        "com.android.chrome",               // Chrome
        "org.mozilla.firefox",              // Firefox
        "com.microsoft.launcher",           // Microsoft Launcher
    )

    fun runFullScan(): List<Threat> {
        val threats = mutableListOf<Threat>()

        // 1. Signature matches
        threats += scanSignatureMatches()

        // 2. High-risk permission combos
        threats += scanPermissionCombos()

        // 3. High risk-score apps (not already flagged by signature)
        threats += scanHighRiskScoreApps(alreadyFlagged = threats.map { it.packageName }.toSet())

        // 4. Behavioral detections
        threats += behaviorDetector.detectBehaviorThreats()

        // 5. v6.0.0 scans — each isolated so one failure can't abort the whole scan
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        threats += safeScan { scanPermissionAbuse() }
        db?.let { database -> threats += safeScan { scanSigningIntegrity(database) } }
        threats += safeScan { scanTrackerSdks() }
        if (prefs.getBoolean("overlay_protection_enabled", true)) {
            threats += safeScan { scanOverlayRisk() }
        }
        threats += safeScan { scanWebView() }

        // 6. v7.0.0 scans
        threats += safeScan { scanAccessibilityAbuse() }
        threats += safeScan { scanIntentHijacking() }
        threats += safeScan { scanContentProviders() }

        // 7. v8.0.0 scans
        threats += safeScan { scanPackageEnumeration() }

        // 8. v9.0.0 scans
        threats += safeScan { scanSELinux() }
        threats += safeScan { scanVerifiedBoot() }
        threats += safeScan { scanUserProfileCloning() }
        threats += safeScan { scanNetworkNamespaceBypass() }

        return threats.distinctBy { it.packageName + it.title }
    }

    // ── Signature match scan ─────────────────────────────────────────────────

    private fun scanSignatureMatches(): List<Threat> {
        val pm = context.packageManager
        val installed = pm.getInstalledPackages(0)
        val threats = mutableListOf<Threat>()

        for (pkg in installed) {
            val sig = MalwareSignatures.findByPackage(pkg.packageName) ?: continue
            val appName = try {
                pm.getApplicationLabel(pkg.applicationInfo!!).toString()
            } catch (e: Exception) { pkg.packageName }

            val severity = when (sig.severityLevel) {
                4 -> ThreatSeverity.CRITICAL
                3 -> ThreatSeverity.HIGH
                2 -> ThreatSeverity.MEDIUM
                else -> ThreatSeverity.LOW
            }
            threats += Threat(
                packageName = pkg.packageName,
                appName = appName,
                severity = severity,
                title = "Known Malware: ${sig.malwareName}",
                explanation = "${sig.malwareName} (family: ${sig.family}) matches a known malicious package name in the ShieldOS signature database.",
                recommendedAction = "Uninstall immediately. Run a full device scan."
            )
        }
        return threats
    }

    // ── Permission combo scan ────────────────────────────────────────────────

    private fun scanPermissionCombos(): List<Threat> {
        val pm = context.packageManager
        val installed = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        val threats = mutableListOf<Threat>()

        for (pkg in installed) {
            if (pkg.applicationInfo == null) continue
            if (pkg.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (pkg.packageName in TRUSTED_APPS) continue  // skip known legitimate apps
            val perms = pkg.requestedPermissions?.toList() ?: continue
            val combos = permissionAnalyzer.analyzeCombo(perms)
            if (combos.isEmpty()) continue

            val appName = try {
                pm.getApplicationLabel(pkg.applicationInfo!!).toString()
            } catch (e: Exception) { pkg.packageName }

            for ((_, description) in combos) {
                threats += Threat(
                    packageName = pkg.packageName,
                    appName = appName,
                    severity = ThreatSeverity.HIGH,
                    title = "Dangerous Permission Combo",
                    explanation = "$appName: $description",
                    recommendedAction = "Review this app carefully. Revoke permissions or uninstall if unexpected."
                )
            }
        }
        return threats
    }

    // ── High risk-score apps ─────────────────────────────────────────────────

    private fun scanHighRiskScoreApps(alreadyFlagged: Set<String>): List<Threat> {
        return permissionAnalyzer.getAllAppsInfo()
            .filter { it.riskScore >= 60 && it.packageName !in alreadyFlagged && !it.isSystemApp && it.packageName !in TRUSTED_APPS }
            .map { app ->
                val sev = when {
                    app.riskScore >= 80 -> ThreatSeverity.CRITICAL
                    else -> ThreatSeverity.HIGH
                }
                Threat(
                    packageName = app.packageName,
                    appName = app.appName,
                    severity = sev,
                    title = "High-Risk Permission Profile (score ${app.riskScore}/100)",
                    explanation = "${app.appName} has ${app.grantedDangerousPermissions.size} dangerous permissions and a risk score of ${app.riskScore}/100.",
                    recommendedAction = "Review permissions in Settings → Apps → ${app.appName}."
                )
            }
    }

    private inline fun safeScan(scan: () -> List<Threat>): List<Threat> =
        try { scan() } catch (e: Exception) { emptyList() }

    // ── v6.0.0 scans ─────────────────────────────────────────────────────────

    fun scanPermissionAbuse(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        val usageStats = context.getSystemService(Context.USAGE_STATS_SERVICE) as? android.app.usage.UsageStatsManager ?: return threats
        val thirtyDaysAgo = System.currentTimeMillis() - 30L * 24 * 60 * 60 * 1000
        val usageMap = try {
            usageStats.queryUsageStats(
                android.app.usage.UsageStatsManager.INTERVAL_MONTHLY, thirtyDaysAgo, System.currentTimeMillis()
            )?.associateBy { it.packageName } ?: emptyMap()
        } catch (e: Exception) { emptyMap() }
        // Without usage access the map is empty and every app would look unused
        if (usageMap.isEmpty()) return threats

        val sensitivePerms = listOf(
            android.Manifest.permission.CAMERA to "Camera",
            android.Manifest.permission.RECORD_AUDIO to "Microphone",
            android.Manifest.permission.ACCESS_FINE_LOCATION to "Location"
        )

        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName == context.packageName) continue
            if (app.packageName in TRUSTED_APPS) continue

            val grantedSensitive = sensitivePerms.filter { (perm, _) ->
                pm.checkPermission(perm, app.packageName) == android.content.pm.PackageManager.PERMISSION_GRANTED
            }
            if (grantedSensitive.isEmpty()) continue

            val lastUsed = usageMap[app.packageName]?.lastTimeUsed ?: 0L
            val daysSinceUse = if (lastUsed == 0L) 999 else ((System.currentTimeMillis() - lastUsed) / 86400000).toInt()
            if (daysSinceUse < 30) continue

            val appLabel = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
            val permNames = grantedSensitive.map { it.second }.joinToString(", ")
            threats += Threat(
                packageName = app.packageName,
                appName = appLabel,
                severity = ThreatSeverity.MEDIUM,
                title = "Permission Abuse: $appLabel",
                explanation = "This app has $permNames permission but you haven't used it in $daysSinceUse days. It may be collecting data in the background.",
                recommendedAction = "Review this app's permissions in Settings > Apps > $appLabel"
            )
        }
        return threats
    }

    fun scanSigningIntegrity(db: ThreatDatabase): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        for (app in pm.getInstalledApplications(0)) {
            try {
                val certHash = getAppCertHash(pm, app.packageName) ?: continue
                val appLabel = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                val existing = kotlinx.coroutines.runBlocking { db.appSignatureDao().getByPackage(app.packageName) }
                if (existing == null) {
                    kotlinx.coroutines.runBlocking {
                        db.appSignatureDao().insert(
                            AppSignatureEntity(
                                packageName = app.packageName,
                                certHash = certHash,
                                firstSeen = System.currentTimeMillis()
                            )
                        )
                    }
                } else if (existing.certHash != certHash) {
                    threats += Threat(
                        packageName = app.packageName,
                        appName = appLabel,
                        severity = ThreatSeverity.CRITICAL,
                        title = "App tampering: $appLabel changed signature!",
                        explanation = "$appLabel changed its signing certificate! This may indicate the app was replaced with a malicious version.",
                        recommendedAction = "Uninstall $appLabel immediately and reinstall from official source."
                    )
                }
            } catch (e: Exception) { /* skip inaccessible apps */ }
        }
        return threats
    }

    private fun getAppCertHash(pm: android.content.pm.PackageManager, packageName: String): String? {
        return try {
            val certBytes = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(packageName, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
                info.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                val info = pm.getPackageInfo(packageName, android.content.pm.PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                info.signatures?.firstOrNull()?.toByteArray()
            } ?: return null
            java.security.MessageDigest.getInstance("SHA-256").digest(certBytes)
                .joinToString("") { "%02x".format(it) }
        } catch (e: Exception) { null }
    }

    fun scanTrackerSdks(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        val trackerPatterns = mapOf(
            "com/google/firebase/analytics" to "Firebase Analytics",
            "com/facebook/ads" to "Facebook Ads",
            "com/appsflyer" to "AppsFlyer",
            "com/adjust" to "Adjust",
            "io/branch" to "Branch.io",
            "com/braze" to "Braze",
            "com/appboy" to "Braze",
            "com/amplitude" to "Amplitude",
            "com/mixpanel" to "Mixpanel",
            "com/segment" to "Segment",
            "com/chartboost" to "Chartboost",
            "com/flurry" to "Flurry",
            "com/mopub" to "MoPub",
            "com/ironsource" to "IronSource",
            "com/unity3d/ads" to "Unity Ads",
            "com/vungle" to "Vungle",
            "com/inmobi" to "InMobi",
            "com/tapjoy" to "Tapjoy",
            "net/pubnub" to "PubNub",
            "com/onesignal" to "OneSignal",
            "com/bugsnag" to "Bugsnag",
            "io/sentry" to "Sentry",
            "com/crashlytics" to "Crashlytics",
            "com/newrelic" to "New Relic",
            "com/datadog" to "Datadog"
        )

        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName == context.packageName) continue
            try {
                val apkPath = app.sourceDir ?: continue
                val foundTrackers = mutableSetOf<String>()
                java.util.zip.ZipFile(apkPath).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entryName = entries.nextElement().name
                        for ((pattern, trackerName) in trackerPatterns) {
                            if (entryName.contains(pattern)) foundTrackers += trackerName
                        }
                    }
                }
                if (foundTrackers.size >= 5) {
                    val appLabel = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                    threats += Threat(
                        packageName = app.packageName,
                        appName = appLabel,
                        severity = ThreatSeverity.LOW,
                        title = "Heavy surveillance: $appLabel uses ${foundTrackers.size} trackers",
                        explanation = "Found: ${foundTrackers.joinToString(", ")}. This app extensively tracks your behavior.",
                        recommendedAction = "Consider replacing $appLabel with a privacy-respecting alternative."
                    )
                }
            } catch (e: Exception) { /* skip inaccessible APKs */ }
        }
        return threats
    }

    fun scanOverlayRisk(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? android.app.AppOpsManager ?: return threats

        val bankingApps = setOf(
            "com.chase.sig.android", "com.bankofamerica.digitalbanking", "com.wellsfargo.android.app",
            "com.citi.citimobile", "com.discover.mcd", "com.paypal.android.p2pmobile", "com.venmo",
            "com.google.android.apps.authenticator2", "com.authy.authy", "com.microsoft.authenticator",
            "com.coinbase.android", "com.kraken.invest.app", "com.binance.dev",
            "com.usaa.mobile.android.usaa", "com.ally.MobileBanking"
        )

        val usageStats = context.getSystemService(Context.USAGE_STATS_SERVICE) as? android.app.usage.UsageStatsManager
        val now = System.currentTimeMillis()
        val recentStats = usageStats?.queryUsageStats(
            android.app.usage.UsageStatsManager.INTERVAL_DAILY, now - 60_000, now
        )
        val foregroundPkg = recentStats?.maxByOrNull { it.lastTimeUsed }?.packageName
        val isBankingForeground = foregroundPkg != null && foregroundPkg in bankingApps

        for (app in pm.getInstalledApplications(0)) {
            if (app.packageName in TRUSTED_APPS) continue
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            try {
                val mode = appOps.checkOpNoThrow(
                    android.app.AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, app.uid, app.packageName
                )
                if (mode == android.app.AppOpsManager.MODE_ALLOWED) {
                    val appLabel = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                    val sev = if (isBankingForeground) ThreatSeverity.HIGH else ThreatSeverity.MEDIUM
                    val extra = if (isBankingForeground) " Banking app is active!" else ""
                    threats += Threat(
                        packageName = app.packageName,
                        appName = appLabel,
                        severity = sev,
                        title = "Overlay risk: $appLabel can draw over other apps",
                        explanation = "$appLabel has SYSTEM_ALERT_WINDOW permission and can overlay banking apps.$extra Risk of tapjacking.",
                        recommendedAction = "Revoke overlay permission in Settings > Apps > Special app access > Display over other apps"
                    )
                }
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    fun scanWebView(): List<Threat> {
        val threats = mutableListOf<Threat>()
        try {
            val info = context.packageManager.getPackageInfo("com.google.android.webview", 0)
            val version = info.versionName ?: "0"
            val major = version.split(".").firstOrNull()?.toIntOrNull() ?: 0
            if (major in 1..109) {
                threats += Threat(
                    packageName = "com.google.android.webview",
                    appName = "System WebView",
                    severity = ThreatSeverity.HIGH,
                    title = "Outdated WebView — multiple security vulnerabilities",
                    explanation = "WebView version $version is outdated (need 110+). All apps using WebView are at risk from known CVEs.",
                    recommendedAction = "Update Android System WebView via Google Play Store."
                )
            }
        } catch (e: Exception) { /* WebView not found */ }
        return threats
    }

    // ── v7.0.0: Rogue Accessibility Service Detector ─────────────────────────

    fun scanAccessibilityAbuse(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE)
            as? android.view.accessibility.AccessibilityManager ?: return threats

        val knownMalwareFamilies = setOf("cerberus", "alien", "eventbot", "oscorp", "sharkbot")
        val installedServices = try {
            am.getInstalledAccessibilityServiceList()
        } catch (e: Exception) { return threats }

        for (svc in installedServices) {
            val pkgName = svc.resolveInfo.serviceInfo.packageName ?: continue
            if (pkgName == context.packageName) continue
            try {
                val pkgInfo = pm.getPackageInfo(pkgName, PackageManager.GET_PERMISSIONS)
                if (pkgInfo.applicationInfo == null) continue
                if (pkgInfo.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
                if (pkgName in TRUSTED_APPS) continue

                val perms = pkgInfo.requestedPermissions?.toSet() ?: emptySet()
                val hasInternet = "android.permission.INTERNET" in perms
                val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in perms

                if (!hasInternet && !hasOverlay) continue

                val appName = try { pm.getApplicationLabel(pkgInfo.applicationInfo!!).toString() } catch (e: Exception) { pkgName }
                val pkgLower = pkgName.lowercase()
                val matchedFamily = knownMalwareFamilies.firstOrNull { pkgLower.contains(it) }
                val extraNote = if (matchedFamily != null) " Matches known malware family: $matchedFamily." else ""

                threats += Threat(
                    packageName = pkgName,
                    appName = appName,
                    severity = ThreatSeverity.HIGH,
                    title = "Accessibility Abuse: $appName has dangerous accessibility access",
                    explanation = "$appName has BIND_ACCESSIBILITY_SERVICE" +
                        (if (hasInternet) " + INTERNET" else "") +
                        (if (hasOverlay) " + overlay" else "") +
                        " — a combination used by banking trojans to steal credentials.$extraNote",
                    recommendedAction = "Revoke accessibility access in Settings → Accessibility. Uninstall if unknown."
                )
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    // ── v7.0.0: Deep Link / Intent Hijacking Guard ───────────────────────────

    fun scanIntentHijacking(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        val sensitiveSchemes = setOf("https", "market", "payment", "geo", "mailto", "tel")

        // Map scheme+host -> list of packages that claim it
        val schemeClaimers = mutableMapOf<String, MutableList<String>>()

        for (pkg in pm.getInstalledPackages(0)) {
            if (pkg.applicationInfo == null) continue
            if (pkg.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (pkg.packageName in TRUSTED_APPS) continue

            try {
                val activities = pm.getPackageInfo(pkg.packageName, PackageManager.GET_ACTIVITIES)
                    .activities ?: continue
                for (actInfo in activities) {
                    val intent = android.content.Intent(android.content.Intent.ACTION_VIEW)
                    // Check via IntentFilter list from PackageManager
                    val resolveInfos = pm.queryIntentActivities(
                        android.content.Intent(android.content.Intent.ACTION_VIEW).also {
                            it.addCategory(android.content.Intent.CATEGORY_BROWSABLE)
                        }, PackageManager.MATCH_ALL
                    )
                    for (ri in resolveInfos) {
                        if (ri.activityInfo.packageName != pkg.packageName) continue
                        // Check if this pkg intercepts sensitive schemes via wildcard
                        val filters = try {
                            pm.getPackageInfo(pkg.packageName, PackageManager.GET_ACTIVITIES)
                        } catch (e: Exception) { null } ?: continue
                        // We flag if the app claims BROWSABLE with https or payment schemes
                        // and is not a trusted browser
                        val appName = try { pm.getApplicationLabel(pkg.applicationInfo!!).toString() } catch (e: Exception) { pkg.packageName }
                        for (scheme in sensitiveSchemes) {
                            val key = "$scheme://${pkg.packageName}"
                            schemeClaimers.getOrPut(key) { mutableListOf() }.add(appName)
                        }
                        break
                    }
                }
            } catch (e: Exception) { /* skip */ }
        }

        // Also scan for explicit deep link intent filters
        val browseIntent = android.content.Intent(android.content.Intent.ACTION_VIEW).apply {
            addCategory(android.content.Intent.CATEGORY_BROWSABLE)
        }
        for (scheme in sensitiveSchemes) {
            browseIntent.data = android.net.Uri.parse("$scheme://example.com")
            val resolvers = try {
                pm.queryIntentActivities(browseIntent, PackageManager.MATCH_ALL)
            } catch (e: Exception) { continue }

            val nonSystem = resolvers.filter { ri ->
                ri.activityInfo.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM == 0 &&
                    ri.activityInfo.packageName !in TRUSTED_APPS &&
                    ri.activityInfo.packageName != context.packageName
            }
            if (nonSystem.size > 1) {
                // Multiple apps competing for the same scheme
                val competing = nonSystem.map {
                    try { pm.getApplicationLabel(it.activityInfo.applicationInfo).toString() } catch (e: Exception) { it.activityInfo.packageName }
                }.joinToString(", ")
                threats += Threat(
                    packageName = nonSystem.first().activityInfo.packageName,
                    appName = competing,
                    severity = ThreatSeverity.MEDIUM,
                    title = "Intent Hijack Risk: Multiple apps intercept $scheme:// links",
                    explanation = "These apps all claim to handle $scheme:// deep links: $competing. One may intercept OAuth tokens or payment flows.",
                    recommendedAction = "Review which apps handle $scheme:// in Settings → Apps → Open by default."
                )
            } else if (nonSystem.size == 1) {
                val ri = nonSystem.first()
                val pkgName = ri.activityInfo.packageName
                val appName = try { pm.getApplicationLabel(ri.activityInfo.applicationInfo).toString() } catch (e: Exception) { pkgName }
                threats += Threat(
                    packageName = pkgName,
                    appName = appName,
                    severity = ThreatSeverity.MEDIUM,
                    title = "Intent Hijack Risk: $appName intercepts $scheme:// links — may steal OAuth tokens or payments",
                    explanation = "$appName has registered as a handler for $scheme:// deep links. If unexpected, it may intercept logins, OAuth flows, or payments.",
                    recommendedAction = "Check Settings → Apps → $appName → Open by default to review which links it handles."
                )
            }
        }
        return threats.distinctBy { it.packageName + it.title }
    }

    // ── v7.0.0: Content Provider Leak Scanner ───────────────────────────────

    fun scanContentProviders(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        val sensitiveAuthorities = listOf("contacts", "sms", "mms", "call_log", "files", "media", "downloads", "telephony")

        for (pkg in pm.getInstalledPackages(PackageManager.GET_PROVIDERS)) {
            if (pkg.applicationInfo == null) continue
            if (pkg.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (pkg.packageName in TRUSTED_APPS) continue
            val providers = pkg.providers ?: continue

            for (provider in providers) {
                if (!provider.exported) continue
                // No read or write permission required = open to all apps
                val noReadPerm = provider.readPermission.isNullOrEmpty()
                val noWritePerm = provider.writePermission.isNullOrEmpty()
                if (!noReadPerm && !noWritePerm) continue

                val authority = provider.authority ?: continue
                val isSensitive = sensitiveAuthorities.any { authority.contains(it, ignoreCase = true) }
                if (!isSensitive) continue

                val appName = try { pm.getApplicationLabel(pkg.applicationInfo!!).toString() } catch (e: Exception) { pkg.packageName }
                threats += Threat(
                    packageName = pkg.packageName,
                    appName = appName,
                    severity = ThreatSeverity.HIGH,
                    title = "Data Leak: $appName exposes content://$authority without access control",
                    explanation = "$appName exports a content provider (content://$authority) with no read/write permission required. Any app can access this data.",
                    recommendedAction = "Report to the app developer or uninstall if data exposure is unacceptable."
                )
            }
        }
        return threats
    }

    // ── v8.0.0: Package Enumeration Scanner ─────────────────────────────────

    private fun scanPackageEnumeration(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        for (app in pm.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            if (app.packageName in TRUSTED_APPS) continue
            try {
                val pkgInfo = pm.getPackageInfo(app.packageName, PackageManager.GET_PERMISSIONS)
                val perms = pkgInfo.requestedPermissions?.toSet() ?: continue
                if ("android.permission.QUERY_ALL_PACKAGES" !in perms) continue
                val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                threats += Threat(
                    packageName = app.packageName,
                    appName = appName,
                    severity = ThreatSeverity.MEDIUM,
                    title = "Privacy Risk: $appName scans all installed apps (possible fingerprinting)",
                    explanation = "$appName requests QUERY_ALL_PACKAGES permission, allowing it to see every app installed on your device. This is used for device fingerprinting and profiling.",
                    recommendedAction = "Unless $appName is a security or utility app that genuinely needs this, consider uninstalling it."
                )
            } catch (e: Exception) { /* skip */ }
        }
        return threats
    }

    // ── v9.0.0: SELinux Policy Monitor ──────────────────────────────────────

    private fun scanSELinux(): List<Threat> {
        val threats = mutableListOf<Threat>()
        // Lazily start the policy watcher; it lives for the rest of the process.
        SELinuxWatcher.start()

        val enforce = try {
            java.io.File("/sys/fs/selinux/enforce").readText().trim()
        } catch (e: Exception) { null } // not readable by apps on most builds

        if (enforce == "0") {
            threats += Threat(
                packageName = "android",
                appName = "SELinux Policy",
                severity = ThreatSeverity.CRITICAL,
                title = "SELinux is PERMISSIVE: system-wide sandbox enforcement is disabled",
                explanation = "/sys/fs/selinux/enforce reports 0. In permissive mode SELinux only logs violations instead of blocking them, so a compromised app or process can escape its sandbox. This normally only happens on rooted or tampered devices.",
                recommendedAction = "Reboot the device. If SELinux stays permissive, the system image has been modified — back up your data and reflash the official firmware."
            )
        }
        if (SELinuxWatcher.policyChanged) {
            threats += Threat(
                packageName = "android",
                appName = "SELinux Policy",
                severity = ThreatSeverity.CRITICAL,
                title = "SELinux policy changed at runtime",
                explanation = "A change to the SELinux policy files (${SELinuxWatcher.lastChangedPath ?: "/sys/fs/selinux"}) was observed while the device was running. The policy is normally loaded once at boot; a runtime reload is a strong indicator of root tooling or an exploit.",
                recommendedAction = "Reboot the device and run a full scan. If this alert returns, reflash the official firmware."
            )
        }
        return threats
    }

    // ── v9.0.0: Verified Boot Continuous Watcher ────────────────────────────

    private fun scanVerifiedBoot(): List<Threat> {
        val threats = mutableListOf<Threat>()
        var verifiedBootState = "unknown"
        var flashLocked = "1"
        try {
            val cls = Class.forName("android.os.SystemProperties")
            val get = cls.getMethod("get", String::class.java, String::class.java)
            verifiedBootState = (get.invoke(null, "ro.boot.verifiedbootstate", "unknown") as String).trim().lowercase()
            flashLocked = (get.invoke(null, "ro.boot.flash.locked", "1") as String).trim()
        } catch (e: Exception) { /* hidden API blocked — fall through with defaults */ }

        // "unknown"/blank means the property could not be read (SELinux denies it to apps
        // on many builds) — that is absence of evidence, not a failed boot verification.
        val stateReadable = verifiedBootState.isNotBlank() && verifiedBootState != "unknown"
        // "yellow" = locked bootloader with a user-installed key, which is the normal,
        // secure state on GrapheneOS.
        val expectedYellow = verifiedBootState == "yellow" &&
            try { com.valente.shieldos.core.GrapheneOSDetector.detect(context) } catch (e: Exception) { false }

        val problems = mutableListOf<String>()
        if (stateReadable && verifiedBootState != "green" && !expectedYellow) {
            problems += "verified boot state is \"$verifiedBootState\" (expected \"green\")"
        }
        if (flashLocked == "0") problems += "bootloader is unlocked (ro.boot.flash.locked=0)"
        if (android.os.Build.TAGS?.contains("test-keys") == true) {
            problems += "system image is signed with test-keys"
        }

        if (problems.isNotEmpty()) {
            threats += Threat(
                packageName = "android",
                appName = "Verified Boot",
                severity = ThreatSeverity.CRITICAL,
                title = "Verified Boot compromised: ${problems.first()}",
                explanation = "Boot chain integrity check failed (Android ${android.os.Build.VERSION.SDK_INT}): ${problems.joinToString("; ")}. The operating system can no longer be trusted to be the unmodified vendor image, so any other protection on this device can be bypassed.",
                recommendedAction = "If you did not unlock the bootloader or install a custom ROM yourself, reflash the official firmware and re-lock the bootloader."
            )
        }
        return threats
    }

    // ── v9.0.0: Multiple User / Profile Cloning Detector ────────────────────

    private fun scanUserProfileCloning(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val um = context.getSystemService(Context.USER_SERVICE) as? android.os.UserManager ?: return threats
        val currentCount = um.userProfiles.size
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        val baseline = prefs.getInt(PREF_USER_PROFILE_BASELINE, -1)

        if (baseline in 0 until currentCount) {
            threats += Threat(
                packageName = "android",
                appName = "User Profiles",
                severity = ThreatSeverity.HIGH,
                title = "New user profile detected ($baseline → $currentCount)",
                explanation = "The number of profiles attached to this user grew from $baseline to $currentCount since the last scan. Work profiles, cloned-app profiles and private spaces can run a second, hidden copy of any app and are abused by stalkerware and app-cloning tools.",
                recommendedAction = "Go to Settings → Passwords & accounts / Users and remove any profile you did not create yourself."
            )
        }
        prefs.edit().putInt(PREF_USER_PROFILE_BASELINE, currentCount).apply()
        return threats
    }

    // ── v9.0.0: Network Namespace Verification ──────────────────────────────

    @Suppress("DEPRECATION")
    private fun scanNetworkNamespaceBypass(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
            ?: return threats

        var vpnActive = false
        var nonVpnInternet = false
        for (network in cm.allNetworks) {
            val caps = try { cm.getNetworkCapabilities(network) } catch (e: Exception) { null } ?: continue
            if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) {
                vpnActive = true
            } else if (caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                nonVpnInternet = true
            }
        }
        if (!vpnActive || !nonVpnInternet) return threats

        // The physical network carrying the tunnel always exists next to the VPN, so its mere
        // presence proves nothing. Only report when traffic really leaves outside the tunnel:
        // the default route of this process is a non-VPN internet network.
        val activeCaps = try { cm.getNetworkCapabilities(cm.activeNetwork) } catch (e: Exception) { null }
            ?: return threats
        val defaultBypassesVpn = !activeCaps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) &&
            activeCaps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
        if (!defaultBypassesVpn) return threats

        // Our own VPN deliberately excludes this app from the tunnel (addDisallowedApplication).
        if (isOwnVpnRunning()) return threats

        threats += Threat(
            packageName = "android",
            appName = "Network",
            severity = ThreatSeverity.HIGH,
            title = "VPN bypass: traffic can leave the device outside the active VPN",
            explanation = "A VPN is active, but a non-VPN network with internet access is being used as the default route for apps. Split tunnelling, a per-app exclusion or a VPN without lockdown lets traffic leak around the tunnel and exposes your real IP address.",
            recommendedAction = "In Settings → Network → VPN enable \"Always-on VPN\" and \"Block connections without VPN\", and review the VPN app's split-tunnel exclusions."
        )
        return threats
    }

    @Suppress("DEPRECATION")
    private fun isOwnVpnRunning(): Boolean = try {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
        am.getRunningServices(Int.MAX_VALUE).any {
            it.service.packageName == context.packageName &&
                it.service.className == "com.valente.shieldos.network.NetworkMonitorService"
        }
    } catch (e: Exception) { false }

    companion object {
        const val PREF_USER_PROFILE_BASELINE = "user_profile_baseline_count"
    }
}

/**
 * v9.0.0 — watches /sys/fs/selinux for policy changes for the lifetime of the process.
 * Started lazily from [ThreatScanner]; safe to call [start] repeatedly.
 */
object SELinuxWatcher {
    private const val SELINUX_DIR = "/sys/fs/selinux"
    private const val MASK = android.os.FileObserver.MODIFY or android.os.FileObserver.CREATE or
        android.os.FileObserver.DELETE or android.os.FileObserver.MOVED_TO

    /** Files whose modification means the policy / enforcement mode was changed. */
    private val WATCHED = setOf("policy", "load", "enforce", "booleans", "commit_pending_bools")

    @Volatile var policyChanged = false
        private set
    @Volatile var lastChangedPath: String? = null
        private set

    // Strong reference: a FileObserver stops delivering events once garbage-collected.
    private var observer: android.os.FileObserver? = null

    @Synchronized
    fun start() {
        if (observer != null) return
        try {
            observer = createObserver().also { it.startWatching() }
        } catch (e: Exception) { /* selinuxfs not observable on this build */ }
    }

    private fun onPolicyEvent(path: String?) {
        if (path == null || path !in WATCHED) return
        lastChangedPath = "$SELINUX_DIR/$path"
        policyChanged = true
    }

    @Suppress("DEPRECATION")
    private fun createObserver(): android.os.FileObserver =
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            object : android.os.FileObserver(java.io.File(SELINUX_DIR), MASK) {
                override fun onEvent(event: Int, path: String?) = onPolicyEvent(path)
            }
        } else {
            object : android.os.FileObserver(SELINUX_DIR, MASK) {
                override fun onEvent(event: Int, path: String?) = onPolicyEvent(path)
            }
        }
}
