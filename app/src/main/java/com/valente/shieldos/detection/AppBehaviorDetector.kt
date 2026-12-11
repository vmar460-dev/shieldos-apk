package com.valente.shieldos.detection

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import com.valente.shieldos.model.Threat
import com.valente.shieldos.model.ThreatSeverity

/**
 * Detects specific abuse behaviors:
 *  - Accessibility service abuse
 *  - Overlay (SYSTEM_ALERT_WINDOW) abuse
 *  - Device Admin abuse
 *  - Notification Listener abuse
 *  - SMS abuse
 */
class AppBehaviorDetector(private val context: Context) {

    fun detectBehaviorThreats(): List<Threat> {
        val threats = mutableListOf<Threat>()
        threats += detectAccessibilityAbuse()
        threats += detectOverlayAbuse()
        threats += detectDeviceAdminAbuse()
        threats += detectNotificationListenerAbuse()
        threats += detectSmsAbuse()
        threats += detectWorkProfileAbuse()
        threats += detectForegroundServiceAbuse()
        threats += detectWorkProfileBridge()
        return threats
    }

    // ── Accessibility abuse ──────────────────────────────────────────────────

    private fun detectAccessibilityAbuse(): List<Threat> {
        val pm = context.packageManager
        val threats = mutableListOf<Threat>()

        val accessibilityServices = pm.getInstalledPackages(PackageManager.GET_SERVICES)
            .filter { it.services != null }
            .flatMap { pkg ->
                pkg.services
                    ?.filter { svc ->
                        svc.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
                    }
                    ?.map { Pair(pkg, it) }
                    ?: emptyList()
            }

        for ((pkg, _) in accessibilityServices) {
            val appName = pm.getApplicationLabel(pkg.applicationInfo!!).toString()
            if (pkg.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
            threats += Threat(
                packageName = pkg.packageName,
                appName = appName,
                severity = ThreatSeverity.HIGH,
                title = "Accessibility Service Registered",
                explanation = "$appName registers an Accessibility Service. Malware abuses this for keylogging and UI interaction without consent.",
                recommendedAction = "Review in Settings → Accessibility. Revoke if unknown."
            )
        }
        return threats
    }

    // ── Overlay abuse ────────────────────────────────────────────────────────

    private fun detectOverlayAbuse(): List<Threat> {
        val pm = context.packageManager
        val threats = mutableListOf<Threat>()

        pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).forEach { pkg ->
            if (pkg.applicationInfo == null) return@forEach
            if (pkg.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) return@forEach
            val perms = pkg.requestedPermissions?.toList() ?: return@forEach
            if ("android.permission.SYSTEM_ALERT_WINDOW" in perms) {
                val appName = pm.getApplicationLabel(pkg.applicationInfo!!).toString()
                threats += Threat(
                    packageName = pkg.packageName,
                    appName = appName,
                    severity = ThreatSeverity.MEDIUM,
                    title = "Overlay Permission Requested",
                    explanation = "$appName requests SYSTEM_ALERT_WINDOW (draw over other apps). Trojans use this to overlay fake login screens.",
                    recommendedAction = "Revoke in Settings → Apps → $appName → Display over other apps."
                )
            }
        }
        return threats
    }

    // ── Device Admin abuse ───────────────────────────────────────────────────

    private fun detectDeviceAdminAbuse(): List<Threat> {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return emptyList()
        val pm = context.packageManager
        val threats = mutableListOf<Threat>()

        try {
            val admins = dpm.activeAdmins ?: return emptyList()
            for (admin in admins) {
                val pkg = admin.packageName
                try {
                    val pkgInfo = pm.getPackageInfo(pkg, 0)
                    if (pkgInfo.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
                    val appName = pm.getApplicationLabel(pkgInfo.applicationInfo!!).toString()
                    threats += Threat(
                        packageName = pkg,
                        appName = appName,
                        severity = ThreatSeverity.HIGH,
                        title = "Device Administrator Active",
                        explanation = "$appName has Device Administrator rights. Ransomware and spyware use this to prevent removal.",
                        recommendedAction = "Revoke in Settings → Security → Device Admin Apps."
                    )
                } catch (e: Exception) { /* skip */ }
            }
        } catch (e: SecurityException) { /* no permission */ }
        return threats
    }

    // ── Notification Listener abuse ──────────────────────────────────────────

    private fun detectNotificationListenerAbuse(): List<Threat> {
        val pm = context.packageManager
        val threats = mutableListOf<Threat>()

        pm.getInstalledPackages(PackageManager.GET_SERVICES).forEach { pkg ->
            if (pkg.applicationInfo == null) return@forEach
            if (pkg.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) return@forEach
            pkg.services?.forEach { svc ->
                if (svc.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE") {
                    val appName = pm.getApplicationLabel(pkg.applicationInfo!!).toString()
                    threats += Threat(
                        packageName = pkg.packageName,
                        appName = appName,
                        severity = ThreatSeverity.HIGH,
                        title = "Notification Listener Service",
                        explanation = "$appName has a Notification Listener. Malware uses this to steal OTP codes and banking notifications.",
                        recommendedAction = "Review in Settings → Notifications → Notification Access."
                    )
                }
            }
        }
        return threats
    }

    // ── SMS abuse ────────────────────────────────────────────────────────────

    private fun detectSmsAbuse(): List<Threat> {
        val pm = context.packageManager
        val threats = mutableListOf<Threat>()

        pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).forEach { pkg ->
            if (pkg.applicationInfo == null) return@forEach
            if (pkg.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) return@forEach
            val perms = pkg.requestedPermissions?.toList() ?: return@forEach
            val hasRead = "android.permission.READ_SMS" in perms
            val hasSend = "android.permission.SEND_SMS" in perms
            val hasReceive = "android.permission.RECEIVE_SMS" in perms

            if (hasRead && hasSend && hasReceive) {
                val appName = pm.getApplicationLabel(pkg.applicationInfo!!).toString()
                threats += Threat(
                    packageName = pkg.packageName,
                    appName = appName,
                    severity = ThreatSeverity.CRITICAL,
                    title = "Full SMS Control",
                    explanation = "$appName requests READ + SEND + RECEIVE SMS. This combo is characteristic of SMS fraud trojans and banking malware.",
                    recommendedAction = "Uninstall or revoke SMS permissions immediately if this is not your default SMS app."
                )
            }
        }
        return threats
    }

    // ── v7.0.0: Work Profile Abuse Detector ─────────────────────────────────

    fun detectWorkProfileAbuse(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val pm = context.packageManager
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return threats
        val userManager = context.getSystemService(android.os.UserManager::class.java) ?: return threats

        try {
            val activeAdmins = dpm.activeAdmins ?: return threats

            for (adminComponent in activeAdmins) {
                val pkgName = adminComponent.packageName
                if (pkgName == context.packageName) continue // skip ourselves

                try {
                    val pkgInfo = pm.getPackageInfo(pkgName, 0)
                    if (pkgInfo.applicationInfo == null) continue
                    if (pkgInfo.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue

                    val appName = try { pm.getApplicationLabel(pkgInfo.applicationInfo!!).toString() } catch (e: Exception) { pkgName }

                    // Check if the app has a launcher icon (visible to user)
                    val launchIntent = pm.getLaunchIntentForPackage(pkgName)
                    val hasLauncherIcon = launchIntent != null

                    if (!hasLauncherIcon) {
                        threats += Threat(
                            packageName = pkgName,
                            appName = appName,
                            severity = ThreatSeverity.HIGH,
                            title = "Hidden Admin: $appName has device admin rights but no visible icon — possible spyware",
                            explanation = "$appName has Device Administrator rights but no launcher icon, making it invisible to the user. This is a common tactic used by stalkerware and corporate MDM spyware.",
                            recommendedAction = "Revoke admin rights in Settings → Security → Device Admin Apps, then uninstall."
                        )
                    }
                } catch (e: Exception) { /* skip inaccessible packages */ }
            }

            // Check for unexpected work profiles
            val profiles = try { userManager.userProfiles } catch (e: Exception) { emptyList() }
            if (profiles.size > 1) {
                // Multiple user profiles present — could indicate MDM or work profile abuse
                val profileCount = profiles.size - 1 // subtract primary user
                threats += Threat(
                    packageName = "android.os.UserManager",
                    appName = "Work/Secondary Profile",
                    severity = ThreatSeverity.LOW,
                    title = "Work Profile Active: $profileCount secondary profile(s) detected",
                    explanation = "This device has $profileCount active work/secondary profile(s). Work profiles can be used by MDM software to monitor all app activity within the profile.",
                    recommendedAction = "Review work profiles in Settings → Accounts. Remove any profiles you did not set up."
                )
            }
        } catch (e: SecurityException) { /* no permission to query admins */ }
        return threats
    }

    // ── v8.0.0 ───────────────────────────────────────────────────────────────

    fun detectForegroundServiceAbuse(): List<Threat> {
        val threats = mutableListOf<Threat>()
        val activityManager = context.getSystemService(android.content.Context.ACTIVITY_SERVICE) as? android.app.ActivityManager ?: return threats
        val pm = context.packageManager
        val TRUSTED_APPS = setOf(
            "com.whatsapp", "com.google.android.gm", "com.spotify.music",
            "com.android.systemui", "com.google.android.gms", context.packageName
        )
        val twentyFourHoursMs = 24 * 60 * 60 * 1000L
        try {
            @Suppress("DEPRECATION")
            val runningServices = activityManager.getRunningServices(200) ?: return threats
            for (svc in runningServices) {
                val pkgName = svc.service.packageName
                if (pkgName in TRUSTED_APPS) continue
                try {
                    val pkgInfo = pm.getPackageInfo(pkgName, 0)
                    if (pkgInfo.applicationInfo == null) continue
                    if (pkgInfo.applicationInfo!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
                    if (!svc.foreground) continue
                    val runningMs = System.currentTimeMillis() - svc.activeSince
                    if (runningMs < twentyFourHoursMs) continue
                    val hours = runningMs / (60 * 60 * 1000)
                    val appName = try { pm.getApplicationLabel(pkgInfo.applicationInfo!!).toString() } catch (e: Exception) { pkgName }
                    threats += Threat(
                        packageName = pkgName,
                        appName = appName,
                        severity = ThreatSeverity.MEDIUM,
                        title = "Hidden Service: $appName has been running silently for $hours hours",
                        explanation = "$appName has a foreground service that has been running for $hours hours. If its notification is blank or minimal, it may be hiding suspicious activity.",
                        recommendedAction = "Review $appName in Settings → Apps → Running services. Uninstall if unknown."
                    )
                } catch (e: Exception) { /* skip */ }
            }
        } catch (e: Exception) { /* skip */ }
        return threats
    }

    fun detectWorkProfileBridge(): List<Threat> {
        val threats = mutableListOf<Threat>()
        try {
            val userManager = context.getSystemService(android.content.Context.USER_SERVICE) as? android.os.UserManager ?: return threats
            val profiles = userManager.userProfiles
            if (profiles.size <= 1) return threats // No work profile
            val pm = context.packageManager
            val crossProfilePerms = listOf(
                "android.permission.INTERACT_ACROSS_USERS",
                "android.permission.INTERACT_ACROSS_USERS_FULL",
                "android.permission.MANAGE_USERS"
            )
            for (app in pm.getInstalledApplications(0)) {
                if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0) continue
                if (app.packageName == context.packageName) continue
                try {
                    val pkgInfo = pm.getPackageInfo(app.packageName, android.content.pm.PackageManager.GET_PERMISSIONS)
                    val perms = pkgInfo.requestedPermissions?.toSet() ?: continue
                    val hasCrossProfile = crossProfilePerms.any { it in perms }
                    if (!hasCrossProfile) continue
                    val appName = try { pm.getApplicationLabel(app).toString() } catch (e: Exception) { app.packageName }
                    threats += Threat(
                        packageName = app.packageName,
                        appName = appName,
                        severity = ThreatSeverity.HIGH,
                        title = "Work Data Leak: $appName is accessing work profile data from personal space",
                        explanation = "$appName has cross-profile permissions that allow it to access your work profile data. This is unusual for a non-system app.",
                        recommendedAction = "Review $appName. If not a corporate-approved app, uninstall it."
                    )
                } catch (e: Exception) { /* skip */ }
            }
        } catch (e: Exception) { /* skip */ }
        return threats
    }
}
