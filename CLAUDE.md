# Templar Shield — v2.1.0 Final Polish Pass

## Project Location
/home/vm/Proyectos/shieldos-apk

## Build & CI Commands
```bash
./gradlew assembleRelease 2>&1 | tail -60
gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status
gh run download <id> --repo vmar460-dev/shieldos-apk --name TemplarShield-apk --dir /home/vm/Downloads/shieldos-v11
find /home/vm/Downloads/shieldos-v11 -name '*.apk' -type f -exec ls -lh {} \;
```

## Success Criteria
1. `./gradlew assembleRelease` exits 0 with no warnings about unresolved references
2. Git pushed to main, CI passes (gh run watch --exit-status returns 0)
3. APK downloaded, size > 5MB
4. All 10 changes below are applied

## Package: com.valente.shieldos | Min SDK 26, Target 35, Kotlin 1.9.22
## UI: Material3 dark, navy #0A0E1A, gold #C9A84C
## Room DB: v3 (already complete, do NOT bump unless you add new entities/columns)

## Critical Rules
- isMinifyEnabled = false (do NOT change)
- Do NOT change .github/workflows/build.yml
- All Android API calls need try/catch
- Run ./gradlew assembleRelease locally before committing
- Fix ALL compilation errors before git push

## AUDIT FINDINGS — Base v2.0.0 is well-implemented. Only these 10 items need attention:

### CHANGE 1: Version bump — app/build.gradle.kts
Change `versionCode = 9` → `versionCode = 10`
Change `versionName = "2.0.0"` → `versionName = "2.1.0"`

### CHANGE 2: Access tab icon — create new eye icon
Create `app/src/main/res/drawable/ic_access.xml`:
```xml
<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="24dp"
    android:height="24dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="?attr/colorControlNormal"
        android:pathData="M12,4.5C7,4.5 2.73,7.61 1,12c1.73,4.39 6,7.5 11,7.5s9.27,-3.11 11,-7.5c-1.73,-4.39 -6,-7.5 -11,-7.5zM12,17c-2.76,0 -5,-2.24 -5,-5s2.24,-5 5,-5 5,2.24 5,5 -2.24,5 -5,5zM12,9c-1.66,0 -3,1.34 -3,3s1.34,3 3,3 3,-1.34 3,-3 -1.34,-3 -3,-3z" />
</vector>
```
Then in `app/src/main/res/menu/bottom_nav_menu.xml`, find the item with id `accessLogFragment` and change its icon from `@drawable/ic_shield` to `@drawable/ic_access`.

### CHANGE 3: Panic button — confirmation dialog before activating
In `DashboardFragment.kt`, the long-press listener directly calls `activatePanicMode()`.
Wrap it with an AlertDialog:
```kotlin
binding.btnPanic.setOnLongClickListener {
    try {
        android.app.AlertDialog.Builder(requireContext())
            .setTitle("🚨 Activate Panic Mode?")
            .setMessage("This will start the network monitor, attempt to lock the screen if Device Admin is enabled, and send an SMS to your panic contact.")
            .setPositiveButton("ACTIVATE") { _, _ -> activatePanicMode() }
            .setNegativeButton("Cancel", null)
            .show()
    } catch (e: Exception) {
        activatePanicMode()
    }
    true
}
```

### CHANGE 4: Panic button — subtle styled (outlined red, not solid red)
In `fragment_dashboard.xml`, the `btnPanic` button currently uses `app:backgroundTint="#FF3B30"`.
Change it to outlined style (red border, transparent fill):
- Add `style="@style/Widget.Material3.Button.OutlinedButton"`
- Keep `android:textColor="#FF3B30"`
- Add `app:strokeColor="#FF3B30"` and `app:strokeWidth="2dp"`
- Remove `app:backgroundTint="#FF3B30"` or set to `@android:color/transparent`

### CHANGE 5: Access tab — empty state message
In `fragment_access_log.xml`, add a TextView for the empty state BELOW the RecyclerView:
```xml
<TextView
    android:id="@+id/tvEmptyAccess"
    android:layout_width="match_parent"
    android:layout_height="wrap_content"
    android:layout_marginTop="40dp"
    android:gravity="center"
    android:text="No recent camera or mic access detected"
    android:textColor="#8E8E93"
    android:textSize="15sp"
    android:visibility="gone" />
```
In `AccessLogFragment.kt`, in the collect lambda that calls `adapter.submitList(it)`:
```kotlin
viewModel.accessLogs.collect { logs ->
    adapter.submitList(logs)
    binding.tvEmptyAccess.visibility = if (logs.isEmpty()) View.VISIBLE else View.GONE
}
```

### CHANGE 6: Network tab — empty state for event list
In `fragment_network.xml`, find the section with `rvNetworkEvents`. After it, add:
```xml
<TextView
    android:id="@+id/tvEmptyNetworkEvents"
    android:layout_width="match_parent"
    android:layout_height="wrap_content"
    android:layout_marginTop="16dp"
    android:gravity="center"
    android:text="No connections recorded yet.\nEnable Network Monitor in Settings."
    android:textColor="#8E8E93"
    android:textSize="13sp"
    android:visibility="gone" />
```
In `NetworkFragment.kt`, in the collect lambda for networkEventDao:
```kotlin
app.database.networkEventDao().getRecent(100).collect { events ->
    networkEventAdapter.submitList(events)
    _binding?.tvEmptyNetworkEvents?.visibility = if (events.isEmpty()) View.VISIBLE else View.GONE
}
```

### CHANGE 7: App list — complete detectPurpose() function
In `AppListFragment.kt`, the `detectPurpose()` function body was truncated. Make sure it reads:
```kotlin
private fun detectPurpose(packageName: String): String {
    val pkg = packageName.lowercase()
    return when {
        pkg.contains("bank") || pkg.contains("pay") || pkg.contains("wallet") ||
            pkg.contains("finance") || pkg.contains("chase") || pkg.contains("wellsfargo") ||
            pkg.contains("barclays") || pkg.contains("hsbc") || pkg.contains("revolut") -> "Banking"
        pkg.contains("whatsapp") || pkg.contains("telegram") || pkg.contains("signal") ||
            pkg.contains("messenger") || pkg.contains("chat") || pkg.contains("discord") ||
            pkg.contains("slack") || pkg.contains("viber") -> "Messaging"
        pkg.contains("chrome") || pkg.contains("firefox") || pkg.contains("browser") ||
            pkg.contains("opera") || pkg.contains("edge") || pkg.contains("brave") ||
            pkg.contains("duckduck") -> "Browser"
        pkg.startsWith("com.android") || pkg.startsWith("com.google.android") ||
            pkg.contains("systemui") || pkg.contains("launcher") || pkg.contains("settings") -> "System"
        else -> "Unknown"
    }
}
```
Read the entire AppListFragment.kt first to see if detectPurpose body is already complete or truncated/empty.

### CHANGE 8: Settings — add Export Signatures button
In `activity_settings.xml`, after `btnImportSignatures`, add:
```xml
<com.google.android.material.button.MaterialButton
    android:id="@+id/btnExportSignatures"
    style="@style/Widget.Material3.Button.OutlinedButton"
    android:layout_width="match_parent"
    android:layout_height="wrap_content"
    android:layout_marginTop="8dp"
    android:text="Export Signatures" />
```
In `SettingsActivity.kt`, in `setupV2Listeners()`:
```kotlin
binding.btnExportSignatures.setOnClickListener {
    try {
        startActivity(Intent(this, SignatureImportActivity::class.java))
    } catch (e: Exception) { /* ignore */ }
}
```

### CHANGE 9: RecyclerView animation for threats
In `DashboardFragment.kt`, `setupRecyclerView()`, add:
```kotlin
binding.rvThreats.itemAnimator = androidx.recyclerview.widget.DefaultItemAnimator()
```

### CHANGE 10: ThreatAdapter — smooth acknowledge animation
Check `ThreatAdapter.kt` to verify it uses the acknowledge callback properly.
If acknowledge just calls the callback without animation, make sure the adapter uses `notifyItemRemoved` or `DiffUtil` properly.
The `ListAdapter` base class handles this automatically — just confirm it extends `ListAdapter`.

## Implementation order
1. Read each file before editing it (never blindly overwrite)
2. Apply changes 1-10 in order
3. `./gradlew assembleRelease 2>&1 | tail -60` — fix all errors
4. `git add -A && git commit -m "feat: v2.1.0 - complete all 9 features, full audit pass" && git push origin main`
5. `gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status`
6. Download APK: `gh run download <id> --repo vmar460-dev/shieldos-apk --name TemplarShield-apk --dir /home/vm/Downloads/shieldos-v11`
7. Verify: `find /home/vm/Downloads/shieldos-v11 -name '*.apk' -type f -exec ls -lh {} \;`

## Pitfalls
- `gh run download` nests artifact name as dir: use `find` to locate the APK
- Never blindly overwrite XML layouts — read the full file first with Bash
- `style` attribute on MaterialButton must come before other attributes in XML or the build fails (actually order doesn't matter in XML, but make sure the style exists: Widget.Material3.Button.OutlinedButton is valid)
- AlertDialog.Builder needs import `android.app.AlertDialog`
- Room DB is at v3 — do NOT create a v4 migration
- isMinifyEnabled must stay false
- Do NOT modify build.yml
