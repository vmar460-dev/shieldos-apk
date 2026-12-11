# Templar Shield v6.0.0 — 10 New Security Features

## Project
- Package: `com.valente.shieldos`
- Root: `/home/vm/Proyectos/shieldos-apk`
- Build: `./gradlew assembleRelease`
- Branch: `main` → push to trigger CI

## Critical Rules (READ FIRST)
- `isMinifyEnabled = false` — NEVER change, EVER
- `isShrinkResources = false` — NEVER change, EVER
- Do NOT touch `.github/workflows/build.yml`
- NO `signingConfigs` in build.gradle.kts
- Room DB: bump version 5 → 6 AND add migration SQL
- Fix ALL compilation errors before git push

## Step 1: Version Bump in `app/build.gradle.kts`
- `versionCode = 28`
- `versionName = "6.0.0"`

## Step 2: New DB entities

### Create `app/src/main/java/com/valente/shieldos/db/AppSignatureEntity.kt`
```kotlin
package com.valente.shieldos.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "app_signatures")
data class AppSignatureEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val certHash: String,
    val firstSeen: Long
)
```

### Create `app/src/main/java/com/valente/shieldos/db/AppSignatureDao.kt`
```kotlin
package com.valente.shieldos.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface AppSignatureDao {
    @Query("SELECT * FROM app_signatures WHERE packageName = :pkg LIMIT 1")
    suspend fun getByPackage(pkg: String): AppSignatureEntity?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(entity: AppSignatureEntity)

    @Query("DELETE FROM app_signatures")
    suspend fun clearAll()
}
```

## Step 3: Update `db/ThreatDatabase.kt`
1. Add `AppSignatureEntity::class` to `@Database` entities list
2. Change `version = 5` to `version = 6`
3. Add `abstract fun appSignatureDao(): AppSignatureDao`
4. Add migration:
```kotlin
val MIGRATION_5_6 = object : Migration(5, 6) {
    override fun migrate(database: SupportSQLiteDatabase) {
        database.execSQL("CREATE TABLE IF NOT EXISTS `app_signatures` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `packageName` TEXT NOT NULL, `certHash` TEXT NOT NULL, `firstSeen` INTEGER NOT NULL)")
    }
}
```
5. Add `MIGRATION_5_6` to the `addMigrations(...)` call

NOTE: existing `SignatureEntity` (table "signatures") is for malware sigs — do NOT touch it.
AppSignatureEntity is table "app_signatures" — different table!

## Step 4: Create `service/PhishingScanner.kt`

```kotlin
package com.valente.shieldos.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationCompat
import androidx.preference.PreferenceManager

class PhishingScanner : NotificationListenerService() {

    companion object {
        val PHISHING_DOMAINS = setOf(
            "phishing-site.com", "malware-download.net", "fake-paypal.com",
            "secure-login-verify.com", "account-suspended.info", "verify-identity.net",
            "bank-secure.net", "password-reset-now.com", "login-verify-account.com",
            "apple-id-locked.com", "amazon-security-alert.com", "paypal-secure.info",
            "google-account-verify.net", "facebook-login-secure.com", "netflix-billing.info",
            "microsoft-verify.net", "irs-refund-claim.com", "usps-package-delivery.info",
            "fedex-tracking-secure.com", "dhl-delivery-confirm.com", "crypto-wallet-secure.com",
            "bitcoin-double.net", "eth-airdrop-claim.com", "nft-claim-free.com",
            "metamask-verify.net", "coinbase-secure-login.com", "binance-verify-account.com",
            "kraken-security.info", "support-apple-id.com", "myapple-account.com",
            "icloud-verify.net", "signin-google.com", "accounts-google-verify.com",
            "gmail-security-alert.net", "amazon-prime-renew.com", "amazon-account-suspended.info",
            "amaz0n-login.com", "paypa1.com", "paypal-service.info", "paypall-secure.com",
            "chase-bank-verify.com", "bankofamerica-secure.net", "wells-fargo-alert.com",
            "citi-bank-login.com", "discover-card-verify.com", "capital-one-secure.net",
            "netflix-account-hold.com", "spotify-billing-update.com", "disney-plus-verify.com",
            "covid-relief-fund.com", "government-stimulus.info", "irs-tax-refund.net",
            "social-security-verify.com", "medicare-update.info", "va-benefits-claim.com",
            "lottery-winner-claim.com", "sweepstakes-prize.net", "free-gift-card.info",
            "exploit-kit.net", "ransomware-download.com", "keylogger-install.net",
            "phish-kit.net", "credential-harvest.com", "account-takeover.info",
            "identity-theft.net", "social-engineer.com", "smishing-text.net",
            "lookalike-domain.net", "login-secure-now.info", "verify-now-urgent.net",
            "action-required-account.com", "suspended-account-reactivate.info",
            "update-payment.com", "billing-failed-update.info", "subscription-expired.net",
            "renew-now-secure.com", "flash-player-update.com", "java-update-required.net",
            "antivirus-alert.com", "virus-detected-scan.net", "computer-infected.info",
            "tech-support-call.com", "microsoft-error-code.net", "windows-defender-alert.info",
            "click-reward.com", "win-prize.info", "work-from-home-earn.net",
            "pharmacy-cheap.com", "meds-no-prescription.info", "redirect-secure.com",
            "tracking-pixel.net", "ad-click-fraud.net", "malvertise.com",
            "trojan-inject.info", "spyware-silent.com", "rootkit-install.info",
            "vishing-call.info", "qr-phish.com", "typosquat-domain.info",
            "homoglyph-attack.com", "unicode-spoof.info", "bitly-redirect.info",
            "shortened-url-phish.com", "confirm-identity-now.net", "browser-update-now.info"
        )
    }

    private val urlRegex = Regex("https?://([^/\\s?#]+)")

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        val prefs = PreferenceManager.getDefaultSharedPreferences(this)
        if (!prefs.getBoolean("phishing_scanner_enabled", true)) return

        val extras = sbn.notification?.extras ?: return
        val text = buildString {
            extras.getCharSequence("android.title")?.let { append(it) }
            append(" ")
            extras.getCharSequence("android.text")?.let { append(it) }
        }

        val appName = try {
            packageManager.getApplicationLabel(
                packageManager.getApplicationInfo(sbn.packageName, 0)
            ).toString()
        } catch (e: Exception) { sbn.packageName }

        for (match in urlRegex.findAll(text)) {
            val domain = match.groupValues[1].lowercase().trimEnd('.')
            val baseDomain = domain.split(".").takeLast(2).joinToString(".")
            if (domain in PHISHING_DOMAINS || baseDomain in PHISHING_DOMAINS) {
                try { cancelNotification(sbn.key) } catch (e: Exception) {}
                showPhishingAlert(appName, domain)
                return
            }
        }
    }

    private fun showPhishingAlert(appName: String, domain: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channelId = "phishing_alerts"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(channelId, "Phishing Alerts", NotificationManager.IMPORTANCE_HIGH)
            nm.createNotificationChannel(ch)
        }
        val n = NotificationCompat.Builder(this, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Phishing attempt blocked")
            .setContentText("Blocked from $appName: $domain")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        nm.notify(System.currentTimeMillis().toInt(), n)
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification) {}
}
```

## Step 5: Create `service/WifiGuardService.kt`

```kotlin
package com.valente.shieldos.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.preference.PreferenceManager
import org.json.JSONArray
import org.json.JSONObject

class WifiGuardService : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        if (!prefs.getBoolean("wifi_guard_enabled", true)) return

        val action = intent.action ?: return
        if (action != WifiManager.NETWORK_STATE_CHANGED_ACTION &&
            action != WifiManager.WIFI_STATE_CHANGED_ACTION) return

        val wifiManager = context.applicationContext
            .getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        @Suppress("DEPRECATION")
        val wifiInfo = wifiManager.connectionInfo ?: return
        @Suppress("DEPRECATION")
        val ssid = wifiInfo.ssid?.removePrefix("\"")?.removeSuffix("\"") ?: return
        @Suppress("DEPRECATION")
        val bssid = wifiInfo.bssid ?: return

        if (ssid.isBlank() || ssid == "<unknown ssid>" || bssid == "02:00:00:00:00:00") return

        val knownJson = prefs.getString("wifi_known_networks", "{}") ?: "{}"
        val known = try { JSONObject(knownJson) } catch (e: Exception) { JSONObject() }

        if (known.has(ssid)) {
            val knownBssids = known.getJSONArray(ssid)
            var found = false
            for (i in 0 until knownBssids.length()) {
                if (knownBssids.getString(i) == bssid) { found = true; break }
            }
            if (!found) {
                showEvilTwinAlert(context, ssid, bssid)
                knownBssids.put(bssid)
                known.put(ssid, knownBssids)
            }
        } else {
            val arr = JSONArray()
            arr.put(bssid)
            known.put(ssid, arr)
        }

        prefs.edit().putString("wifi_known_networks", known.toString()).apply()
    }

    private fun showEvilTwinAlert(context: Context, ssid: String, bssid: String) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channelId = "wifi_guard"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(channelId, "WiFi Security", NotificationManager.IMPORTANCE_HIGH)
            nm.createNotificationChannel(ch)
        }
        val n = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Possible Evil Twin WiFi!")
            .setContentText("\"$ssid\" seen before with different router. Someone may be intercepting traffic!")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        nm.notify(("wifi_$bssid").hashCode(), n)
    }
}
```

## Step 6: Create `ui/backup/BackupActivity.kt`

```kotlin
package com.valente.shieldos.ui.backup

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.preference.PreferenceManager
import com.valente.shieldos.R
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class BackupActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_backup)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        title = "Backup & Restore"
        findViewById<Button>(R.id.btnExportBackup).setOnClickListener { exportBackup() }
        findViewById<Button>(R.id.btnImportBackup).setOnClickListener { importBackup() }
    }

    private fun exportBackup() {
        try {
            val prefs = PreferenceManager.getDefaultSharedPreferences(this)
            val map = prefs.all.mapValues { it.value.toString() }
            val json = JSONObject(map)
            val date = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val file = File(getExternalFilesDir(null), "templar_backup_$date.json")
            file.writeText(json.toString(2))
            Toast.makeText(this, "Backup saved: ${file.name}", Toast.LENGTH_LONG).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Export failed: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun importBackup() {
        val intent = Intent(Intent.ACTION_GET_CONTENT).apply { type = "*/*" }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQUEST_IMPORT)
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_IMPORT && resultCode == Activity.RESULT_OK) {
            try {
                val uri = data?.data ?: return
                val text = contentResolver.openInputStream(uri)?.bufferedReader()?.readText() ?: return
                val json = JSONObject(text)
                val prefs = PreferenceManager.getDefaultSharedPreferences(this)
                val editor = prefs.edit()
                json.keys().forEach { key ->
                    when (val value = json.get(key).toString()) {
                        "true" -> editor.putBoolean(key, true)
                        "false" -> editor.putBoolean(key, false)
                        else -> value.toLongOrNull()?.let { editor.putLong(key, it) }
                            ?: value.toIntOrNull()?.let { editor.putInt(key, it) }
                            ?: editor.putString(key, value)
                    }
                }
                editor.apply()
                Toast.makeText(this, "Backup restored!", Toast.LENGTH_LONG).show()
            } catch (e: Exception) {
                Toast.makeText(this, "Import failed: ${e.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    override fun onSupportNavigateUp(): Boolean { onBackPressed(); return true }

    companion object { const val REQUEST_IMPORT = 100 }
}
```

## Step 7: Create `res/layout/activity_backup.xml`

```xml
<?xml version="1.0" encoding="utf-8"?>
<ScrollView xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent"
    android:layout_height="match_parent">
    <LinearLayout
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:orientation="vertical"
        android:padding="24dp">
        <TextView
            android:layout_width="match_parent"
            android:layout_height="wrap_content"
            android:text="Backup &amp; Restore"
            android:textSize="22sp"
            android:textStyle="bold"
            android:layout_marginBottom="8dp" />
        <TextView
            android:layout_width="match_parent"
            android:layout_height="wrap_content"
            android:text="Export your Templar Shield settings to a file, or restore from a previous backup."
            android:textSize="14sp"
            android:layout_marginBottom="24dp" />
        <Button
            android:id="@+id/btnExportBackup"
            android:layout_width="match_parent"
            android:layout_height="wrap_content"
            android:text="Export Backup"
            android:layout_marginBottom="16dp" />
        <Button
            android:id="@+id/btnImportBackup"
            android:layout_width="match_parent"
            android:layout_height="wrap_content"
            android:text="Import Backup" />
    </LinearLayout>
</ScrollView>
```

## Step 8: Modify `detection/ThreatScanner.kt`

READ the file first. Then add these functions. The existing file has a TRUSTED_APPS set — use it.

Add these 5 new functions to ThreatScanner (keeping all existing code intact):

### scanPermissionAbuse
```kotlin
fun scanPermissionAbuse(context: Context): List<Threat> {
    val threats = mutableListOf<Threat>()
    val pm = context.packageManager
    val usageStats = context.getSystemService(Context.USAGE_STATS_SERVICE) as? android.app.usage.UsageStatsManager ?: return threats
    val thirtyDaysAgo = System.currentTimeMillis() - 30L * 24 * 60 * 60 * 1000
    val usageMap = try {
        usageStats.queryUsageStats(
            android.app.usage.UsageStatsManager.INTERVAL_MONTHLY, thirtyDaysAgo, System.currentTimeMillis()
        )?.associateBy { it.packageName } ?: emptyMap()
    } catch (e: Exception) { emptyMap() }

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
```

### scanSigningIntegrity
```kotlin
fun scanSigningIntegrity(context: Context, db: com.valente.shieldos.db.ThreatDatabase): List<Threat> {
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
                        com.valente.shieldos.db.AppSignatureEntity(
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
```

### scanTrackerSdks
```kotlin
fun scanTrackerSdks(context: Context): List<Threat> {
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
```

### scanOverlayRisk
```kotlin
fun scanOverlayRisk(context: Context): List<Threat> {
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
```

### scanWebView
```kotlin
fun scanWebView(context: Context): List<Threat> {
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
```

## Step 9: Modify `detection/ClipboardMonitor.kt`

READ the file first (already done — 76 lines). Add sensitive data detection.

Add these fields to the class (after existing fields):
```kotlin
private val sensitiveHandler = android.os.Handler(android.os.Looper.getMainLooper())
private var clearRunnable: Runnable? = null
private val creditCardRegex = Regex("""\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b""")
private val hexKeyRegex = Regex("[0-9a-fA-F]{64,}")
```

Modify the listener body — after `clipChangeCount++`, add:
```kotlin
val prefs = androidx.preference.PreferenceManager.getDefaultSharedPreferences(appContext)
if (prefs.getBoolean("clipboard_auto_clear", true)) {
    checkSensitiveClipboardData()
}
```

Add this new private function to ClipboardMonitor:
```kotlin
private fun checkSensitiveClipboardData() {
    val text = try {
        clipboard?.primaryClip?.getItemAt(0)?.text?.toString() ?: return
    } catch (e: Exception) { return }
    
    val isSensitive = creditCardRegex.containsMatchIn(text) ||
        text.contains("-----BEGIN") ||
        hexKeyRegex.containsMatchIn(text) ||
        text.trim().split(Regex("\\s+")).let { words ->
            words.size in listOf(12, 24) && words.all { it.matches(Regex("[a-z]{3,8}")) }
        }
    
    if (!isSensitive) return
    
    // Show notification
    showSensitiveDataAlert()
    
    // Schedule auto-clear after 30s
    clearRunnable?.let { sensitiveHandler.removeCallbacks(it) }
    clearRunnable = Runnable {
        try {
            clipboard?.setPrimaryClip(android.content.ClipData.newPlainText("", ""))
        } catch (e: Exception) { /* ignore */ }
    }.also { sensitiveHandler.postDelayed(it, 30_000) }
}

private fun showSensitiveDataAlert() {
    val nm = appContext.getSystemService(Context.NOTIFICATION_SERVICE) as android.app.NotificationManager
    val channelId = "clipboard_alerts"
    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
        val ch = android.app.NotificationChannel(channelId, "Clipboard Security", android.app.NotificationManager.IMPORTANCE_HIGH)
        nm.createNotificationChannel(ch)
    }
    val n = androidx.core.app.NotificationCompat.Builder(appContext, channelId)
        .setSmallIcon(android.R.drawable.ic_dialog_alert)
        .setContentTitle("Sensitive data in clipboard")
        .setContentText("Credit card, private key, or seed phrase detected — will auto-clear in 30s")
        .setPriority(androidx.core.app.NotificationCompat.PRIORITY_HIGH)
        .setAutoCancel(true)
        .build()
    nm.notify("clipboard_sensitive".hashCode(), n)
}
```

NOTE: ClipboardMonitor needs `import android.content.Context` for the notification. Add it if missing.

## Step 10: Modify `service/LocalAIBotService.kt`

READ the file first. Find the existing periodic task block (the coroutine that runs every 30 min). Add a call to `checkExfiltration()`.

Add this function to LocalAIBotService:
```kotlin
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
```

Then find the existing periodic check call site and add `checkExfiltration()`.

## Step 11: Modify `service/ScanWorker.kt`

READ the file first. Find where threats are saved to the DB after scanning. Add calls to the 5 new ThreatScanner functions and save results.

Pattern: `threats.addAll(ThreatScanner.scanNewFunction(applicationContext))` or similar.

For scanSigningIntegrity, pass the database: `ThreatScanner.scanSigningIntegrity(applicationContext, database)`.

The database instance is likely already available in ScanWorker — check how it's accessed.

## Step 12: Modify `ui/settings/SettingsActivity.kt`

READ the file first (573 lines). Find the pattern for adding toggles (SwitchCompat or Switch with label). Add 6 new items at the end of the existing list using the SAME pattern.

The 6 new settings:
1. pref=`phishing_scanner_enabled`, title="Phishing Scanner", subtitle="Block phishing links in notifications"
2. pref=`clipboard_auto_clear`, title="Auto-clear Sensitive Clipboard", subtitle="Clear clipboard 30s after detecting credit cards, keys, seed phrases"
3. pref=`wifi_guard_enabled`, title="WiFi Security Alerts", subtitle="Alert on possible evil twin access points"
4. pref=`overlay_protection_enabled`, title="Overlay Attack Protection", subtitle="Alert when apps draw over banking apps"
5. pref=`exfiltration_detection_enabled`, title="Data Exfiltration Alerts", subtitle="Alert on unusual data uploads"
6. Button to open BackupActivity: `startActivity(Intent(this, BackupActivity::class.java))`

## Step 13: Modify `AndroidManifest.xml`

Add before `</application>`:
```xml
<!-- v6.0.0: Phishing Scanner -->
<service
    android:name=".service.PhishingScanner"
    android:exported="false"
    android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE">
    <intent-filter>
        <action android:name="android.service.notification.NotificationListenerService" />
    </intent-filter>
</service>
<!-- v6.0.0: WiFi Guard -->
<receiver android:name=".service.WifiGuardService" android:exported="false">
    <intent-filter>
        <action android:name="android.net.wifi.STATE_CHANGE" />
        <action android:name="android.net.wifi.WIFI_STATE_CHANGED" />
    </intent-filter>
</receiver>
<!-- v6.0.0: Backup Activity -->
<activity android:name=".ui.backup.BackupActivity" android:exported="false" android:label="Backup &amp; Restore" />
```

## Step 14: Git commit and push

```bash
git add -A
git commit -m "feat: v6.0.0 - Grok recommendations: phishing scanner, clipboard protection, permission abuse, WiFi guard, signing integrity, overlay protection, tracker SDK discovery, exfiltration alerts, secure backup, WebView monitor"
git push origin main
```

## Success Criteria
1. `./gradlew assembleRelease` completes with BUILD SUCCESSFUL (zero errors)
2. `app/build/outputs/apk/release/app-release-unsigned.apk` exists
3. `versionCode = 28`, `versionName = "6.0.0"` in build.gradle.kts
4. Room DB version = 6 with MIGRATION_5_6
5. All 6 new files created
6. Git pushed to main

## PITFALLS TO AVOID
- AppSignatureEntity table = "app_signatures"; existing SignatureEntity table = "signatures" — DIFFERENT tables
- ThreatDatabase already has SignatureEntity/SignatureDao — do NOT remove, only ADD
- Use `androidx.preference.PreferenceManager` not deprecated `android.preference.PreferenceManager`
- When adding AppSignatureEntity to @Database entities list, add comma after last existing entity
- ClipboardMonitor runs on main thread — OK for clipboard access
- ThreatScanner.scanSigningIntegrity uses runBlocking — only call it from background thread (ScanWorker is a WorkManager Worker — OK)
- Do NOT use runBlocking inside VPN monitor loop
- ThreatScanner needs import for `com.valente.shieldos.db.AppSignatureEntity` and `AppSignatureDao`
- LocalAIBotService is a LifecycleService — `lifecycleScope` is available
- Read each file before modifying it to understand the existing pattern
