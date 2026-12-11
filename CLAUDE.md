# Templar Shield — v2.0.0 Feature Upgrade

## Goal
Implement 9 major security features and release a signed APK v2.0.0 (versionCode=9).

## Project Location
/home/vm/Proyectos/shieldos-apk

## Build & CI
```
./gradlew assembleRelease 2>&1 | tail -50
gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status
gh run download <id> --repo vmar460-dev/shieldos-apk --name TemplarShield-apk --dir /home/vm/Downloads/shieldos-v10
find /home/vm/Downloads/shieldos-v10 -name '*.apk' -type f -exec ls -lh {} \;
```

## Success criteria
1. ./gradlew assembleRelease exits 0
2. Git pushed to main, CI passes
3. APK downloaded to /home/vm/Downloads/shieldos-v10
4. APK size > 5MB

## Package: com.valente.shieldos | Min SDK 26, Target 35, Kotlin 1.9.22
## UI: Material3 dark, navy #0A0E1A, gold #C9A84C
## Room DB: v2 → must migrate to v3

## Critical rules
- Room DB migration v2 to v3: CREATE TABLE for new entities
- No external chart libs — use Canvas API
- isMinifyEnabled = false (do NOT change)
- All new services need notification channels in ShieldOSApplication
- Use try/catch around ALL Android API calls
- NO ZXing — use URL input + file picker only
- versionCode=9, versionName="2.0.0"

## DB Migration v2→v3 (DO THIS FIRST in ThreatDatabase.kt)
Add MIGRATION_2_3:
```kotlin
val MIGRATION_2_3 = object : Migration(2, 3) {
    override fun migrate(database: SupportSQLiteDatabase) {
        database.execSQL("CREATE TABLE IF NOT EXISTS `network_events` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `appPackage` TEXT NOT NULL, `appName` TEXT NOT NULL, `destIp` TEXT NOT NULL, `destPort` INTEGER NOT NULL, `protocol` TEXT NOT NULL, `timestamp` INTEGER NOT NULL, `flagged` INTEGER NOT NULL DEFAULT 0)")
        database.execSQL("CREATE TABLE IF NOT EXISTS `access_logs` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `appPackage` TEXT NOT NULL, `appName` TEXT NOT NULL, `opType` TEXT NOT NULL, `timestamp` INTEGER NOT NULL, `isBackground` INTEGER NOT NULL DEFAULT 0)")
        database.execSQL("CREATE TABLE IF NOT EXISTS `risk_snapshots` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `timestamp` INTEGER NOT NULL, `riskScore` INTEGER NOT NULL, `activeThreats` INTEGER NOT NULL, `acknowledgedThreats` INTEGER NOT NULL)")
    }
}
```
- Change version 2→3
- Add new entities: NetworkEventEntity::class, AccessLogEntity::class, RiskSnapshotEntity::class
- Add new DAO abstracts: networkEventDao(), accessLogDao(), riskSnapshotDao()
- addMigrations(MIGRATION_1_2, MIGRATION_2_3)

## New files to create

### db/NetworkEventEntity.kt
@Entity("network_events"): id(autoGen), appPackage, appName, destIp, destPort(Int), protocol, timestamp, flagged(Boolean=false)

### db/NetworkEventDao.kt
insert, getRecent(limit=100):Flow, getFlagged():Flow, deleteOlderThan(ts), deleteAll, countRecentConnections(pkg,ip,since):Int

### db/AccessLogEntity.kt
@Entity("access_logs"): id(autoGen), appPackage, appName, opType(String), timestamp, isBackground(Boolean=false)

### db/AccessLogDao.kt
insert, getAll():Flow, getByType(opType):Flow, deleteOlderThan, deleteAll

### db/RiskSnapshotEntity.kt
@Entity("risk_snapshots"): id(autoGen), timestamp, riskScore(Int), activeThreats(Int), acknowledgedThreats(Int)

### db/RiskSnapshotDao.kt
insert, getLast30Days(since:Long):Flow, getRecent30():List, deleteOlderThan

### detection/ThreatIntelligence.kt
Object with KNOWN_BAD_IPS = setOf(50+ IPs: "185.220.101.1"-"185.220.101.48" Tor nodes,
"185.220.100.240"-"185.220.100.244", "23.227.38.1","23.227.38.32","23.227.38.65","23.227.38.74" Cobalt Strike,
"91.108.4.1"-"91.108.4.4", "149.154.160.1"-"149.154.160.3", "5.188.86.1","5.188.86.2","5.188.86.172","5.188.86.173",
"195.123.240.1","195.123.240.168", "78.47.139.1","78.47.139.102","78.47.139.103",
"209.126.123.1","209.126.123.153","164.68.99.1","164.68.99.3","164.68.99.4",
"185.234.218.1","185.234.218.137","185.159.82.1","185.159.82.168","176.111.174.1","176.111.174.218",
"185.161.208.1","185.161.208.2","194.165.16.1","194.165.16.76","91.219.236.1","91.219.236.218",
"192.3.141.1","192.3.141.219")
fun isSuspiciousIp(ip:String):Boolean = ip in KNOWN_BAD_IPS
fun isSuspiciousHour(hour:Int):Boolean = hour in 0..4

### detection/BehaviorBaseline.kt
data class BehaviorData(avgDailyLaunches:Float, typicalHoursActive:Set<Int>, knownPermissions:Set<String>, lastUpdated:Long)
object BehaviorBaseline {
  isLearningMode(ctx): Boolean — if installDate < 7 days (store KEY_INSTALL_DATE in SharedPreferences "behavior_baseline")
  getDaysRemaining(ctx): Int
  loadBaseline(ctx, pkg): BehaviorData? from JSON in SharedPreferences
  saveBaseline(ctx, pkg, data)
  analyzeAnomaly(ctx, pkg, currentLaunches, currentHour, currentPermissions): List<String> anomalies
  Anomaly conditions: launches > avg*10, hour not in typicalHours, new permissions not in known
}

### detection/ClipboardMonitor.kt
Class(context). start(): register ClipboardManager.OnPrimaryClipChangedListener. stop(): unregister.
getRecentClipboardAccessors(): List<String> — iterate installed packages, check AppOpsManager "android:read_clipboard" MODE_ALLOWED.

### service/LocalAIBotService.kt
LifecycleService. companion: start(ctx)/stop(ctx). CHANNEL_AI_BOT="ai_bot_channel". NOTIFICATION_ID=2002.
onCreate: createNotificationChannel, startForeground(2002, buildNotification()), start ClipboardMonitor, scheduleAnalysis with Handler.
scheduleAnalysis: Handler.postDelayed(runnable, 30*60*1000L). runnable calls runHeuristicAnalysis() then reschedules.
runHeuristicAnalysis: check clipboard accessors, set currentRiskLevel=LOW/MEDIUM/HIGH, updateNotification.
buildNotification: title "🤖 Templar AI Bot — Watching", text "Risk Level: $currentRiskLevel", channel CHANNEL_AI_BOT, ongoing=true.

### ShieldDeviceAdminReceiver.kt (package com.valente.shieldos)
class ShieldDeviceAdminReceiver : DeviceAdminReceiver() { override onEnabled/onDisabled empty }

### res/xml/device_admin.xml
<?xml version="1.0" encoding="utf-8"?>
<device-admin><uses-policies><force-lock /></uses-policies></device-admin>

### ui/network/NetworkEventAdapter.kt
ListAdapter<NetworkEventEntity, ViewHolder>. ViewHolder has tvNetEventApp, tvNetEventDest, tvNetEventFlagged(visible if flagged), btnNetEventBlock. onBlock callback.

### ui/access/AccessLogAdapter.kt
ListAdapter<AccessLogEntity, ViewHolder>. tvAccessAppName, tvAccessOpType, tvAccessTimestamp.

### ui/access/AccessLogFragment.kt
Fragment, layout fragment_access_log. RecyclerView rvAccessLog. viewModel: AccessLogViewModel. collect accessLogs, call viewModel.loadAccessLogs(requireContext()) in onViewCreated.

### ui/access/AccessLogViewModel.kt
ViewModel. accessLogs StateFlow from app.database.accessLogDao().getAll(). loadAccessLogs(ctx): IO coroutine queries AppOpsManager for CAMERA ("android:camera") and MIC ("android:record_audio") ops on all installed packages, insert AccessLogEntity for MODE_ALLOWED results.

### ui/timeline/RiskChartView.kt
Custom View. setData(List<RiskSnapshotEntity>). onDraw: green rect (0-30%), yellow rect (30-60%), red rect (60-100%) with alpha 0.2. Axis lines. Line path through snapshot points. Dots at each point. Text labels (0,30,60,100 on Y axis). Paint colors: gold #C9A84C for line/dots.

### ui/timeline/TimelineFragment.kt
Fragment, layout fragment_timeline. Collects riskSnapshotDao.getLast30Days(since=now-30days) → chartView.setData().

### ui/signatures/SignatureImportActivity.kt
AppCompatActivity, layout activity_signature_import. File picker (ACTION_OPEN_DOCUMENT). EditText etSignatureUrl + btnImportUrl. btnExport. Parses JSON array [{packageName,malwareName,family,severityLevel}] → signatureDao.insertAll(). Shows result in tvImportStatus. Export writes JSON to Downloads dir.

## Layout files

### res/layout/fragment_access_log.xml
LinearLayout vertical bg=#0A0E1A pad=16dp. TextView "📷 Camera & Mic Access Log" #C9A84C 20sp bold. RecyclerView id=rvAccessLog.

### res/layout/item_access_log.xml
MaterialCardView bg=#141824 corner=12dp margin=4dp. Horizontal LL: vertical LL (tvAccessAppName white bold 14sp, tvAccessTimestamp gray 12sp) weight=1; TextView tvAccessOpType bg=#C9A84C text black 12sp bold padH=8dp padV=4dp.

### res/layout/fragment_timeline.xml
LinearLayout vertical bg=#0A0E1A pad=16dp. TextView "📈 Security Risk Timeline" #C9A84C 20sp bold. com.valente.shieldos.ui.timeline.RiskChartView id=riskChartView width=match_parent height=300dp bg=#141824. Legend row (green/yellow/red boxes with labels).

### res/layout/item_network_event.xml
MaterialCardView bg=#141824 corner=8dp margin=2dp. Horizontal LL: vertical LL (tvNetEventApp white 13sp bold, tvNetEventDest gray 12sp) weight=1; TextView tvNetEventFlagged red visibility=gone; Button btnNetEventBlock "Block".

### res/layout/activity_signature_import.xml
ScrollView bg=#0A0E1A. LinearLayout pad=16dp. Title "Import Threat Signatures" #C9A84C 22sp. Button btnPickFile "📂 Pick JSON File". Label + EditText etSignatureUrl. Button btnImportUrl "⬇ Import from URL". Button btnExport "📤 Export". TextView tvImportStatus green.

## Existing file modifications

### build.gradle.kts: versionCode=9, versionName="2.0.0"

### SignatureDao.kt add: @Query("SELECT * FROM signatures") suspend fun getAllSignaturesOnce(): List<SignatureEntity>

### ThreatDao.kt add: @Query("SELECT COUNT(*) FROM threats WHERE isAcknowledged = 1") suspend fun getAcknowledgedCount(): Int

### ShieldOSApplication.kt: add CHANNEL_AI_BOT="ai_bot_channel", CHANNEL_ACCESS="access_channel" constants. Create both channels (IMPORTANCE_LOW) in createNotificationChannels().

### ShieldService.kt: in onCreate() after startForeground(), add:
```kotlin
val prefs = getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
if (prefs.getBoolean("ai_bot_enabled", true)) {
    com.valente.shieldos.service.LocalAIBotService.start(this)
}
```

### ScanWorker.kt: in doWork() after getting threats:
1. val criticalCount = threats.count{it.severity==ThreatSeverity.CRITICAL}; highCount...mediumCount...
2. val riskScore = minOf(100, criticalCount*40 + highCount*20 + mediumCount*10)
3. val acknowledged = try { app.database.threatDao().getAcknowledgedCount() } catch(e:Exception) { 0 }
4. app.database.riskSnapshotDao().insert(RiskSnapshotEntity(riskScore=riskScore, activeThreats=threats.size, acknowledgedThreats=acknowledged))

### DashboardFragment.kt:
1. In onViewCreated: check BehaviorBaseline.isLearningMode(requireContext()), show/hide learning banner CardView (add to layout: id=cardLearningMode, yellow #FF9500 bg) with text "🧠 Learning Mode — ${days} days remaining"
2. Add btnPanic (large red button in layout) with setOnLongClickListener { activatePanicMode(); true }
3. activatePanicMode(): startService(NetworkMonitorService ACTION_START), try DevicePolicyManager.lockNow(), try SmsManager.getDefault().sendTextMessage(panicContact,...), show Snackbar("🚨 PANIC MODE ACTIVE")
4. If nav action to timelineFragment is needed, add btnViewTimeline → findNavController().navigate(R.id.timelineFragment)

### fragment_dashboard.xml: add CardView id=cardLearningMode (yellow, initially gone), Button id=btnPanic red large at bottom.

### SettingsActivity.kt: add Switch switchAiBot (pref ai_bot_enabled, start/stop LocalAIBotService). EditText etPanicContact (pref panic_contact). Button btnDeviceAdmin (launch DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN for ShieldDeviceAdminReceiver). Button btnImportSignatures (startActivity SignatureImportActivity).

### activity_settings.xml: add the new views with matching IDs.

### NetworkFragment.kt (ui/apps/): add RecyclerView rvNetworkEvents with NetworkEventAdapter. Collect networkEventDao.getRecent(100).

### fragment_network.xml: add RecyclerView id=rvNetworkEvents.

### NetworkMonitorService.kt: in VPN packet-reading loop, after reading bytes into buffer:
```kotlin
// Best-effort IPv4 parsing
if (buffer.position() >= 20 && (buffer.get(0).toInt() and 0xF0 shr 4) == 4) {
    val destIpBytes = ByteArray(4) { buffer.get(16 + it) }
    val destIp = destIpBytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
    val protocol = buffer.get(9).toInt() and 0xFF
    val protoStr = if (protocol == 6) "TCP" else if (protocol == 17) "UDP" else "OTHER"
    val destPort = if (buffer.position() >= 24 && (protocol == 6 || protocol == 17)) {
        ((buffer.get(22).toInt() and 0xFF) shl 8) or (buffer.get(23).toInt() and 0xFF)
    } else 0
    val flagged = ThreatIntelligence.isSuspiciousIp(destIp) || 
        ThreatIntelligence.isSuspiciousHour(java.util.Calendar.getInstance().get(java.util.Calendar.HOUR_OF_DAY))
    // Insert to DB in coroutine scope
    CoroutineScope(Dispatchers.IO).launch {
        try {
            val app = applicationContext as ShieldOSApplication
            app.database.networkEventDao().insert(NetworkEventEntity(
                appPackage = "unknown", appName = "Unknown App",
                destIp = destIp, destPort = destPort, protocol = protoStr,
                flagged = flagged
            ))
        } catch(e:Exception) {}
    }
}
```
NOTE: Don't break existing VPN functionality. Wrap packet parsing in try/catch.

### AndroidManifest.xml additions:
```xml
<uses-permission android:name="android.permission.SEND_SMS" />
<uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE" android:maxSdkVersion="28" />
<uses-permission android:name="android.permission.MANAGE_APP_OPS_STATS" tools:ignore="ProtectedPermissions" />

<service android:name=".service.LocalAIBotService" android:exported="false"
    android:foregroundServiceType="dataSync" android:stopWithTask="false" />

<activity android:name=".ui.signatures.SignatureImportActivity" android:exported="false" android:label="Import Signatures" />

<receiver android:name=".ShieldDeviceAdminReceiver"
    android:permission="android.permission.BIND_DEVICE_ADMIN" android:exported="true">
    <meta-data android:name="android.app.device_admin" android:resource="@xml/device_admin" />
    <intent-filter><action android:name="android.app.action.DEVICE_ADMIN_ENABLED" /></intent-filter>
</receiver>
```

### nav_graph.xml: add accessLogFragment (com.valente.shieldos.ui.access.AccessLogFragment, layout fragment_access_log) and timelineFragment (com.valente.shieldos.ui.timeline.TimelineFragment, layout fragment_timeline). Add action from dashboardFragment to timelineFragment id=action_dashboard_to_timeline.

### bottom_nav_menu.xml: add 4th item id=accessLogFragment icon=@drawable/ic_shield title="Access"

### strings.xml: add ai_bot_title, panic_button="🚨 PANIC", panic_contact="Panic Contact", learning_mode_banner, device_admin_button, import_signatures, nav_access, access_log_title, timeline_title

## Implementation order
1. build.gradle.kts version bump
2. All new Entity/DAO files
3. ThreatDatabase.kt v3 migration
4. ThreatIntelligence.kt, BehaviorBaseline.kt, ClipboardMonitor.kt
5. LocalAIBotService.kt, ShieldDeviceAdminReceiver.kt, res/xml/device_admin.xml
6. All adapter/fragment/viewmodel files
7. All layout XML files
8. Modify ShieldOSApplication, ShieldService, ScanWorker, DashboardFragment, SettingsActivity, NetworkFragment, NetworkMonitorService
9. AndroidManifest.xml, nav_graph.xml, bottom_nav_menu.xml, strings.xml
10. ./gradlew assembleRelease → fix all errors iteratively
11. git add -A && git commit -m "feat: v2.0.0 - 9 major security features" && git push origin main
12. gh run watch ... --exit-status
13. Download APK, find with `find`, verify > 5MB

## Pitfalls
- gh run download nests: use find to get real APK path
- Room: ALL new entities in @Database entities list
- AppOpsManager: try/catch every call
- Keep isMinifyEnabled = false
- Fragment IDs in bottom_nav_menu must match nav_graph IDs exactly
- DashboardFragment layout needs btnPanic and cardLearningMode IDs added to XML
- SettingsActivity layout needs new view IDs
