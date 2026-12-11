package com.valente.shieldos.detection

import android.content.Context
import android.content.pm.PackageManager
import com.valente.shieldos.model.Threat
import com.valente.shieldos.model.ThreatSeverity

/**
 * Orchestrates all detection sub-systems and returns a consolidated threat list.
 */
class ThreatScanner(private val context: Context) {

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
}
