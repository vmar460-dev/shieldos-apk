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
            .filter { it.riskScore >= 60 && it.packageName !in alreadyFlagged && !it.isSystemApp }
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
