# ShieldOS Templar Shield v1.6.0 UX Improvements

## Goal
Implement UX improvements: per-threat Acknowledge button with animation, Acknowledged History screen, Connected Devices section in Network tab, no system UI interference, threats persist until acknowledged. Build signed APK via CI.

## Project Location
/home/vm/Proyectos/shieldos-apk

## Build Command
```
# No local Android SDK — build happens in GitHub Actions CI
# Just commit + push; CI handles the rest
cd /home/vm/Proyectos/shieldos-apk && git add -A && git commit -m 'feat: v1.6.0 - acknowledge threats, connected devices, no system UI overlap' && git push origin main
```

## Git / CI
- Branch: main
- Remote: origin → https://github.com/vmar460-dev/shieldos-apk
- After push: `gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status`
- Then download: `gh run download <id> --repo vmar460-dev/shieldos-apk --name TemplarShield-apk --dir /home/vm/Downloads/shieldos-v7`
- Find APK: `find /home/vm/Downloads/shieldos-v7 -name '*.apk' -exec ls -lh {} \;`

## Success Criteria
1. All files modified as described
2. `git push` succeeds
3. GitHub Actions build goes green
4. APK downloaded to /home/vm/Downloads/shieldos-v7/
5. APK file is > 4MB

## Color Palette (MUST USE EXACTLY)
- background: #0A0E1A
- surface: #141824
- accent_gold: #C9A84C
- text_primary: #FFFFFF
- text_secondary: #8E8E93
- threat_critical: #FF3B30

## Current State (v1.5.0, versionCode=6)
- ThreatEntity already has `isAcknowledged: Boolean = false` field
- ThreatDao already has `getActiveThreats()` and `acknowledge(id)` queries
- ThreatRepository already has `acknowledge(id)` and `acknowledgeAll()`
- DashboardViewModel already has `acknowledgeById(id)` and `acknowledgeAll()`
- ThreatAdapter already has `btnAcknowledge` button in XML and onClick handler
- Database is version 1 (no migration needed since acknowledged column exists)
- NetworkFragment is in `ui/apps/NetworkFragment.kt` (NOT `ui/network/`)
- Nav graph references: `com.valente.shieldos.ui.apps.NetworkFragment`

## Changes Required

### 1. app/build.gradle.kts
- Bump versionCode = 7, versionName = "1.6.0"
- NO other changes

### 2. MainActivity.kt - Fix system window insets
Add `WindowCompat.setDecorFitsSystemWindows(window, true)` after `super.onCreate(savedInstanceState)`.
Import: `androidx.core.view.WindowCompat`
This prevents content drawing behind status bar or nav bar.

### 3. ThreatEntity.kt - Add acknowledgedAt field
Add `val acknowledgedAt: Long? = null` field to the data class.
The `isAcknowledged` field already exists. Just add `acknowledgedAt`.

### 4. ThreatDao.kt - Add acknowledgedAt update query
Add a query that sets both isAcknowledged and acknowledgedAt:
```kotlin
@Query("UPDATE threats SET isAcknowledged = 1, acknowledgedAt = :timestamp WHERE id = :id")
suspend fun acknowledgeWithTimestamp(id: Long, timestamp: Long)

@Query("SELECT * FROM threats WHERE isAcknowledged = 1 ORDER BY acknowledgedAt DESC")
fun getAcknowledgedThreats(): Flow<List<ThreatEntity>>
```

### 5. ThreatDatabase.kt - Bump to version 2 with migration
Change version from 1 to 2. Add migration:
```kotlin
val MIGRATION_1_2 = object : Migration(1, 2) {
    override fun migrate(database: SupportSQLiteDatabase) {
        database.execSQL("ALTER TABLE threats ADD COLUMN acknowledgedAt INTEGER")
    }
}
```
Add `.addMigrations(MIGRATION_1_2)` to the Room builder.
Remove `.fallbackToDestructiveMigration()` and replace with the migration.

### 6. Threat.kt (model) - Add acknowledgedAt field
Add `val acknowledgedAt: Long? = null` to the Threat data class.
Update `toEntity()` to include `acknowledgedAt = acknowledgedAt`.
Update `fromEntity()` to include `acknowledgedAt = e.acknowledgedAt`.

### 7. ThreatRepository.kt - Add acknowledgeThreat with timestamp
Add method:
```kotlin
suspend fun acknowledgeThreat(id: Long) {
    threatDao.acknowledgeWithTimestamp(id, System.currentTimeMillis())
}

val acknowledgedThreats: Flow<List<Threat>> = threatDao.getAcknowledgedThreats()
    .map { list -> list.map { Threat.fromEntity(it) } }
```

### 8. DashboardViewModel.kt - Add history flow + fade animation acknowledgment
Add:
```kotlin
val acknowledgedThreats: StateFlow<List<Threat>> = app.repository.acknowledgedThreats
    .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

fun acknowledgeThreat(id: Long) {
    viewModelScope.launch { app.repository.acknowledgeThreat(id) }
}

fun restoreThreat(id: Long) {
    viewModelScope.launch { app.repository.restoreThreat(id) }
}
```

### 9. ThreatRepository.kt - Add restoreThreat
```kotlin
suspend fun restoreThreat(id: Long) {
    threatDao.unacknowledge(id)
}
```

### 10. ThreatDao.kt - Add unacknowledge query
```kotlin
@Query("UPDATE threats SET isAcknowledged = 0, acknowledgedAt = NULL WHERE id = :id")
suspend fun unacknowledge(id: Long)
```

### 11. ThreatAdapter.kt - Add fade-out animation on Acknowledge
When user taps Acknowledge, animate the card to alpha=0 over 300ms, THEN call the onAcknowledge callback. Use `ObjectAnimator` or `ViewPropertyAnimator`:
```kotlin
binding.btnAcknowledge.setOnClickListener {
    binding.root.animate()
        .alpha(0f)
        .setDuration(300)
        .withEndAction { onAcknowledge(threat) }
        .start()
}
```
This makes the card fade out before removal.

### 12. DashboardFragment.kt - Add History button + badge update
Add a "View History" button that navigates to ThreatHistoryFragment.
Show count of acknowledged threats on the button.
Use `findNavController().navigate(R.id.threatHistoryFragment)` to navigate.
Update the acknowledge callback to use `viewModel.acknowledgeThreat(it.id)` with animation.

### 13. fragment_dashboard.xml - Add History button
Add a MaterialButton below the secondary actions row:
```xml
<com.google.android.material.button.MaterialButton
    android:id="@+id/btnViewHistory"
    style="@style/Widget.Material3.Button.OutlinedButton"
    android:layout_width="match_parent"
    android:layout_height="wrap_content"
    android:layout_marginTop="4dp"
    android:text="View History (0 dismissed)"
    android:textColor="@color/text_secondary"
    app:cornerRadius="14dp"
    app:strokeColor="@color/text_secondary"
    app:strokeWidth="1dp" />
```
Keep all existing IDs. The button ID must be `btnViewHistory`.

### 14. NEW: ThreatHistoryFragment.kt
Create at `app/src/main/java/com/valente/shieldos/ui/dashboard/ThreatHistoryFragment.kt`:
- Shows list of acknowledged threats using `viewModel.acknowledgedThreats`
- Each item has: title, app name, severity chip, timestamp "Dismissed: HH:mm dd/MM/yyyy", Restore button
- Restore calls `viewModel.restoreThreat(threat.id)`
- Uses ThreatHistoryAdapter

### 15. NEW: ThreatHistoryAdapter.kt
Create at `app/src/main/java/com/valente/shieldos/ui/dashboard/ThreatHistoryAdapter.kt`:
- ListAdapter<Threat, ...>
- Shows threat title, app name, severity
- Shows timestamp formatted as "Dismissed: HH:mm dd/MM/yyyy"
- Has "Restore" button that calls onRestore callback

### 16. NEW: fragment_threat_history.xml
Create at `app/src/main/res/layout/fragment_threat_history.xml`:
- LinearLayout vertical
- Toolbar with "Threat History" title
- RecyclerView with id `rvHistory`
- Empty state text: "No dismissed threats"

### 17. NEW: item_threat_history.xml
Create at `app/src/main/res/layout/item_threat_history.xml`:
- MaterialCardView with navy background
- Title, app name, severity chip, timestamp, Restore button (gold outlined)
- Keep consistent with item_threat.xml style

### 18. nav_graph.xml - Add history destination
Add ThreatHistoryFragment as a destination and add action from dashboardFragment to it:
```xml
<fragment
    android:id="@+id/threatHistoryFragment"
    android:name="com.valente.shieldos.ui.dashboard.ThreatHistoryFragment"
    android:label="Threat History"
    tools:layout="@layout/fragment_threat_history" />
```
Add action in dashboardFragment:
```xml
<action
    android:id="@+id/action_dashboard_to_history"
    app:destination="@id/threatHistoryFragment" />
```

### 19. NetworkFragment.kt (at ui/apps/NetworkFragment.kt) - Add Connected Devices section
Rewrite to show connected devices info. Use ViewBinding with the updated `fragment_network.xml`.
Show:
- WiFi SSID (use WifiManager, requires ACCESS_WIFI_STATE permission)
- Bluetooth paired devices (use BluetoothAdapter, requires BLUETOOTH_CONNECT on API 31+)
- VPN status (use ConnectivityManager)
- USB devices (use UsbManager)

Each item in a RecyclerView using ConnectedDevicesAdapter.

### 20. NEW: ConnectedDevicesAdapter.kt
Create at `app/src/main/java/com/valente/shieldos/ui/network/ConnectedDevicesAdapter.kt`:
```kotlin
data class ConnectedDevice(
    val icon: Int,  // drawable resource
    val name: String,
    val description: String,
    val status: String,  // "SAFE", "SUSPICIOUS", "UNKNOWN"
    val isSuspicious: Boolean = false
)
```
ListAdapter showing: icon, name, description, status badge (green/red/gray).

### 21. NEW: item_connected_device.xml
Create at `app/src/main/res/layout/item_connected_device.xml`:
- MaterialCardView
- Icon (ImageView) on left
- Name + description in middle
- Status badge (TextView) on right: green for SAFE, red for SUSPICIOUS, gray for UNKNOWN

### 22. fragment_network.xml - Rewrite with Connected section
Rewrite with:
- Header "Network Monitor"
- Section "Connected Devices" with RecyclerView `rvConnectedDevices`
- Refresh button `btnRefresh`
- Original network info below in a ScrollView

### 23. AndroidManifest.xml - Add WiFi and Bluetooth permissions
Add:
```xml
<uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
<uses-permission android:name="android.permission.BLUETOOTH" android:maxSdkVersion="30" />
<uses-permission android:name="android.permission.BLUETOOTH_CONNECT" />
<uses-permission android:name="android.permission.USB_PERMISSION" />
```

### 24. strings.xml - Add new strings
Add:
```xml
<string name="nav_history">History</string>
<string name="view_history">View History</string>
<string name="threat_history_title">Threat History</string>
<string name="no_history">No dismissed threats</string>
<string name="restore">Restore</string>
<string name="connected_devices">Connected Devices</string>
<string name="refresh">Refresh</string>
<string name="status_safe">SAFE</string>
<string name="status_suspicious">SUSPICIOUS</string>
<string name="status_unknown">UNKNOWN</string>
```

## CRITICAL Rules
1. Database MUST migrate from v1 to v2 (add acknowledgedAt column) — do NOT use fallbackToDestructiveMigration
2. `WindowCompat.setDecorFitsSystemWindows(window, true)` in MainActivity before setContentView
3. NO edge-to-edge mode
4. ThreatHistoryFragment uses shared DashboardViewModel (via `activityViewModels()` or `by viewModels()`)  
5. NetworkFragment is at `ui/apps/NetworkFragment.kt` — do NOT create new package `ui/network/`
6. ConnectedDevicesAdapter should be in `ui/apps/` package or `ui/network/` — either works, just be consistent with the import in NetworkFragment
7. All new Kotlin must compile — use `try/catch` around all Android API calls that may fail
8. Bluetooth: on API 31+ use `BLUETOOTH_CONNECT` permission; always try/catch SecurityException
9. The fade animation in ThreatAdapter: animate THEN remove (don't remove immediately)
10. Keep ALL existing view IDs in layouts — ViewBinding depends on them

## Existing File Locations (verify before creating)
- `app/src/main/java/com/valente/shieldos/ui/apps/NetworkFragment.kt` (EXISTS)
- `app/src/main/java/com/valente/shieldos/ui/dashboard/ThreatAdapter.kt` (EXISTS)
- `app/src/main/java/com/valente/shieldos/ui/dashboard/DashboardFragment.kt` (EXISTS)
- `app/src/main/java/com/valente/shieldos/db/ThreatEntity.kt` (EXISTS)
- `app/src/main/java/com/valente/shieldos/db/ThreatDao.kt` (EXISTS)

## After All Changes
1. `git add -A`
2. `git commit -m "feat: v1.6.0 - acknowledge threats, connected devices, no system UI overlap"`
3. `git push origin main`
4. `gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status`
5. `gh run download <RUN_ID> --repo vmar460-dev/shieldos-apk --name TemplarShield-apk --dir /home/vm/Downloads/shieldos-v7`
6. `find /home/vm/Downloads/shieldos-v7 -name '*.apk' -exec ls -lh {} \;`
7. Report APK path and size

## Common Pitfalls to Avoid
- `gh run download` creates nested dir: use `find` to get real APK path
- Room migration: add `.addMigrations(MIGRATION_1_2)` BEFORE `.build()`
- If Bluetooth API throws SecurityException, catch it and show "Permission required"
- WifiManager.getConnectionInfo() deprecated on API 31+ — use NetworkCallback or just try/catch
- Do NOT use `activityViewModels()` for ThreatHistoryFragment if DashboardViewModel is not an activity-scoped VM — use regular `by viewModels()` instead
- DashboardViewModel extends AndroidViewModel — it needs Application, not Fragment
- `findNavController()` in Fragment requires the fragment to be attached to NavHost
