# Templar Shield v8.0.0 — Grok Round 2: 10 New Security Features

## Project
- Package: `com.valente.shieldos`
- Root: `/home/vm/Proyectos/shieldos-apk`
- Build: `./gradlew assembleDebug` (to verify), then push for CI
- Branch: `main` → push to trigger CI

## Critical Rules (READ FIRST)
- `isMinifyEnabled = false` — NEVER change, EVER
- `isShrinkResources = false` — NEVER change, EVER
- Do NOT touch `.github/workflows/build.yml`
- NO `signingConfigs` in build.gradle.kts
- Room DB stays at version 6 — no new tables needed
- Fix ALL compilation errors before git push

## Step 1: Version Bump in `app/build.gradle.kts`
Change:
- `versionCode = 30` → `versionCode = 31`
- `versionName = "7.0.0"` → `versionName = "8.0.0"`

## Step 2: Add 7 new scanning functions to `service/ScanWorker.kt`

READ the file first. Then add these private functions inside the class (before `companion object`).
Also add each call in the `doWork()` method inside the `extra +=` block like the existing ones.

### scanMediaProjection
```kotlin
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
```

### scanSensorAbuse
```kotlin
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
```

### scanShortcuts
```kotlin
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
```

### scanAlarmAbuse
```kotlin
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
```

### scanAccountAccess
```kotlin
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
                appOps.unsafeCheckOpNoThrow(android.app.AppOpsManager.OPSTR_GET_ACCOUNTS, app.uid, app.packageName)
            } catch (e: Exception) {
                appOps.checkOpNoThrow(android.app.AppOpsManager.OPSTR_GET_ACCOUNTS, app.uid, app.packageName)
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
```

### scanSAFAbuse
```kotlin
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
```

After adding all 6 functions above, in `doWork()`, add these lines inside the `extra +=` section (like the existing `extra += try { scanNotificationListeners() } catch ...` lines):
```kotlin
extra += try { scanMediaProjection() } catch (e: Exception) { emptyList() }
extra += try { scanSensorAbuse() } catch (e: Exception) { emptyList() }
extra += try { scanShortcuts() } catch (e: Exception) { emptyList() }
extra += try { scanAlarmAbuse() } catch (e: Exception) { emptyList() }
extra += try { scanAccountAccess() } catch (e: Exception) { emptyList() }
extra += try { scanSAFAbuse() } catch (e: Exception) { emptyList() }
```

## Step 3: Add 2 new functions to `detection/AppBehaviorDetector.kt`

READ the file first. Add these two functions as new private functions, then call them from `detectBehaviorThreats()`.

### detectForegroundServiceAbuse
```kotlin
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
```

### detectWorkProfileBridge
```kotlin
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
```

After adding both functions, also add these calls in `detectBehaviorThreats()`:
```kotlin
threats += detectForegroundServiceAbuse()
threats += detectWorkProfileBridge()
```

## Step 4: Add `scanPackageEnumeration` to `detection/ThreatScanner.kt`

READ ThreatScanner.kt first. The file has a `safeScan { }` helper and a `runFullScan()` method with existing scans.

Add this function to the ThreatScanner class:
```kotlin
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
```

Then in `runFullScan()`, add after the existing `safeScan` calls:
```kotlin
threats += safeScan { scanPackageEnumeration() }
```

## Step 5: Create `service/BiometricGuardService.kt`

Create this new file at: `app/src/main/java/com/valente/shieldos/service/BiometricGuardService.kt`

```kotlin
package com.valente.shieldos.service

import android.accessibilityservice.AccessibilityService
import android.app.NotificationManager
import android.view.accessibility.AccessibilityEvent
import androidx.core.app.NotificationCompat
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication

class BiometricGuardService : AccessibilityService() {

    override fun onAccessibilityEvent(event: AccessibilityEvent) {
        if (event.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val prefs = getSharedPreferences("shield_prefs", MODE_PRIVATE)
        if (!prefs.getBoolean("biometric_guard_enabled", false)) return
        val className = event.className?.toString() ?: return
        val isBiometricDialog = className.contains("BiometricPrompt", ignoreCase = true) ||
            className.contains("FingerprintDialog", ignoreCase = true) ||
            className.contains("AuthenticationDialog", ignoreCase = true)
        if (isBiometricDialog) {
            checkForOverlayDuringBiometric()
        }
    }

    private fun checkForOverlayDuringBiometric() {
        try {
            val rootNode = rootInActiveWindow ?: return
            if (rootNode.childCount > 0) {
                showBiometricAlert()
            }
        } catch (e: Exception) { /* skip */ }
    }

    private fun showBiometricAlert() {
        try {
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            val notification = NotificationCompat.Builder(this, ShieldOSApplication.CHANNEL_THREATS)
                .setContentTitle("⚠️ Overlay Attack During Authentication")
                .setContentText("A window overlay was detected during biometric authentication. This may be an attack!")
                .setSmallIcon(R.drawable.ic_threat)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .build()
            nm.notify(9001, notification)
        } catch (e: Exception) { /* skip */ }
    }

    override fun onInterrupt() {}
}
```

## Step 6: Create accessibility config XML

Create `app/src/main/res/xml/biometric_guard_accessibility.xml`:
```xml
<?xml version="1.0" encoding="utf-8"?>
<accessibility-service
    xmlns:android="http://schemas.android.com/apk/res/android"
    android:accessibilityEventTypes="typeWindowStateChanged"
    android:accessibilityFeedbackType="feedbackGeneric"
    android:notificationTimeout="100"
    android:canRetrieveWindowContent="true"/>
```

## Step 7: Register BiometricGuardService in AndroidManifest.xml

READ AndroidManifest.xml first. Find the `</application>` closing tag. Add this BEFORE it:
```xml
<service
    android:name=".service.BiometricGuardService"
    android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"
    android:exported="true">
    <intent-filter>
        <action android:name="android.accessibilityservice.AccessibilityService"/>
    </intent-filter>
    <meta-data
        android:name="android.accessibilityservice"
        android:resource="@xml/biometric_guard_accessibility"/>
</service>
```

## Step 8: Verify compilation
```bash
cd /home/vm/Proyectos/shieldos-apk
./gradlew assembleDebug --no-daemon 2>&1 | tail -30
```

Fix ALL errors. Common issues:
- AppOpsManager method names differ by API — use try/catch to handle both `unsafeCheckOpNoThrow` and `checkOpNoThrow`
- If `OPSTR_RECORD_AUDIO` not found, use string "android:record_audio"
- If `OPSTR_CAMERA` not found, use string "android:camera"
- For AdBlockList.isBlocked() — check what method AdBlockList actually exposes before calling it. READ AdBlockList.kt first. If it doesn't have an `isBlocked(domain)` method, simplify scanShortcuts() to just return emptyList() — it's the least critical feature
- Make sure all imports are correct

## Step 9: Git commit and push
```bash
cd /home/vm/Proyectos/shieldos-apk
git add -A
git commit -m "feat: v8.0.0 - Grok round 2: MediaProjection audit, sensor abuse, shortcut scanner, alarm abuse, account watcher, biometric guard, SAF monitor, work profile bridge"
git push origin main
```

## Step 10: Wait for CI and download APK
```bash
# Wait for the CI run (may take 10-15 minutes)
gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --exit-status

# Download artifact
mkdir -p /home/vm/Downloads/shieldos-v32
gh run download $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --dir /home/vm/Downloads/shieldos-v32

# Find the APK (nested path: gh creates artifactName/file.apk)
find /home/vm/Downloads/shieldos-v32 -name "*.apk" -type f
```

## Step 11: Verify APK
```bash
APK=$(find /home/vm/Downloads/shieldos-v32 -name "*.apk" -type f | head -1)
ls -lh "$APK"
# Must be > 10 MB
```

## Success Criteria
1. `./gradlew assembleDebug` completes with BUILD SUCCESSFUL (zero errors)
2. `versionCode = 31`, `versionName = "8.0.0"` in build.gradle.kts
3. 10 new features implemented (7 in ScanWorker, 2 in AppBehaviorDetector, 1 in ThreatScanner)
4. BiometricGuardService.kt created and registered in Manifest
5. Git pushed to main
6. CI passes
7. APK at /home/vm/Downloads/shieldos-v32/**/*.apk > 10 MB

## PITFALLS TO AVOID
- Read each file BEFORE modifying it
- AppOpsManager: `unsafeCheckOpNoThrow` available API 29+; `checkOpNoThrow` available API 19+; wrap in try/catch
- ActivityManager.getRunningServices() is deprecated but still works; suppress with @Suppress("DEPRECATION")
- AdBlockList: READ that file first to know what methods exist
- Do NOT break existing scan functions
- Do NOT change isMinifyEnabled or isShrinkResources
- Do NOT touch .github/workflows/build.yml
- Room DB stays at version 6 (no new entities)
- BiometricGuardService: xml resource must exist before Manifest references it
