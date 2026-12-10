package com.valente.shieldos.detection

import android.Manifest
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.valente.shieldos.model.AppInfo

class PermissionAnalyzer(private val context: Context) {

    /**
     * Returns a risk score 0–100 for the given package.
     * Factors:
     *  - Number of dangerous permissions requested
     *  - Presence of HIGH_RISK_PERMISSIONS
     *  - Dangerous permission combos
     *  - Signature match
     */
    fun scorePackage(info: PackageInfo): Int {
        val requested = info.requestedPermissions?.toList() ?: emptyList()
        var score = 0

        // 1. Base: each dangerous permission = +3 pts (max 30)
        val dangerous = requested.filter { isDangerous(it) }
        score += (dangerous.size * 3).coerceAtMost(30)

        // 2. High-risk singles: +5 each (max 25)
        val highRisk = dangerous.intersect(MalwareSignatures.HIGH_RISK_PERMISSIONS)
        score += (highRisk.size * 5).coerceAtMost(25)

        // 3. Dangerous combos: +15 each
        for ((combo, _) in MalwareSignatures.DANGEROUS_PERMISSION_COMBOS) {
            if (requested.containsAll(combo)) {
                score += 15
            }
        }

        // 4. Known malware signature: immediate 95
        if (MalwareSignatures.findByPackage(info.packageName) != null) {
            score = score.coerceAtLeast(95)
        }

        return score.coerceIn(0, 100)
    }

    fun buildAppInfo(info: PackageInfo): AppInfo {
        val pm = context.packageManager
        val appName = pm.getApplicationLabel(info.applicationInfo!!).toString()
        val requested = info.requestedPermissions?.toList() ?: emptyList()
        val dangerous = requested.filter { isDangerous(it) }
        val score = scorePackage(info)

        return AppInfo(
            packageName = info.packageName,
            appName = appName,
            versionName = info.versionName ?: "?",
            versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
                info.longVersionCode else info.versionCode.toLong(),
            installedAt = info.firstInstallTime,
            updatedAt = info.lastUpdateTime,
            isSystemApp = info.applicationInfo!!.flags and
                android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0,
            requestedPermissions = requested,
            grantedDangerousPermissions = dangerous,
            riskScore = score,
            riskLabel = when {
                score >= 80 -> "Critical"
                score >= 60 -> "High"
                score >= 35 -> "Medium"
                score >= 15 -> "Low"
                else -> "Safe"
            }
        )
    }

    fun getAllAppsInfo(): List<AppInfo> {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS
        val packages = pm.getInstalledPackages(flags)
        return packages
            .filter { it.applicationInfo != null }
            .map { buildAppInfo(it) }
            .sortedByDescending { it.riskScore }
    }

    fun analyzeCombo(permissions: List<String>): List<Pair<List<String>, String>> {
        return MalwareSignatures.DANGEROUS_PERMISSION_COMBOS.filter { (combo, _) ->
            permissions.containsAll(combo)
        }
    }

    private fun isDangerous(permission: String): Boolean {
        return try {
            val info = context.packageManager.getPermissionInfo(permission, 0)
            info.protection == android.content.pm.PermissionInfo.PROTECTION_DANGEROUS
        } catch (e: PackageManager.NameNotFoundException) {
            false
        }
    }
}
