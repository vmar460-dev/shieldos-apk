# ShieldOS → Templar Shield v1.1.0 Upgrade

## Goal
Upgrade ShieldOS to "Templar Shield" with Templar Knight branding, dark Templar theme, polished UI, app purpose detection, and Android 14 fixes. Build must stay green.

## Project Location
/home/vm/Proyectos/shieldos-apk

## Build Command
```
cd /home/vm/Proyectos/shieldos-apk
# No local Android SDK — build happens in GitHub Actions CI
# Just commit + push; CI handles the rest
```

## Git / CI
- Branch: main
- Remote: origin → https://github.com/vmar460-dev/shieldos-apk
- After push: `gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status`
- Then download: `gh run download <id> --repo vmar460-dev/shieldos-apk --name debug-apk --dir /home/vm/Downloads/shieldos-v2`

## Success Criteria
1. All files modified as described
2. `git push` succeeds
3. GitHub Actions build goes green (assembleDebug)
4. APK downloaded to /home/vm/Downloads/shieldos-v2/

## Color Palette (MUST USE EXACTLY)
- background: #0A0E1A
- surface: #141824
- accent_gold: #C9A84C
- accent_gold_light: #E5C97E
- threat_critical: #FF3B30
- threat_high: #FF9500
- threat_medium: #FFCC00
- threat_low: #34C759
- text_primary: #FFFFFF
- text_secondary: #8E8E93

## Changes Required

### 1. app/build.gradle.kts
- Bump versionCode = 2, versionName = "1.1.0"

### 2. app/src/main/res/values/colors.xml
Replace entirely with new Templar color palette including all colors listed above plus:
- ic_launcher_background: #0A0E1A (REQUIRED for adaptive icon)

### 3. app/src/main/res/values/strings.xml
- app_name → "Templar Shield"
- tagline → "Your Digital Knight"
- mode_standard → "Standard Guard"
- mode_graphene → "Hardened Guard"
- Add: no_threats_title, no_threats_subtitle strings for empty state
- Keep all existing strings, just update/add

### 4. app/src/main/res/values/themes.xml
Replace with dark Templar theme:
- Parent: Theme.Material3.Dark.NoActionBar
- colorPrimary: #C9A84C (gold)
- colorSecondary: #E5C97E
- android:windowBackground: #0A0E1A
- colorSurface: #141824
- colorOnSurface: #FFFFFF
- Remove values-night/themes.xml (dark is default)

### 5. app/src/main/res/drawable/ic_shield.xml
Replace with detailed Templar Knight SVG (vector drawable, 24x24dp viewport 24x24):
- Shield shape with Templar cross (horizontal + vertical bar in center)
- Medieval style, monochrome white (#FFFFFF fill)
- Path-based, no external fonts

### 6. app/src/main/res/drawable/ic_launcher_foreground.xml
Create Templar cross + sword SVG for adaptive icon foreground:
- viewport 108x108 (adaptive icon standard)
- Templar cross in center, sword pointing down
- Gold color #C9A84C
- Paths only

### 7. app/src/main/res/drawable/ic_launcher_background.xml (NEW FILE)
```xml
<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android">
    <solid android:color="#0A0E1A"/>
</shape>
```

### 8. app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml
```xml
<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_launcher_background"/>
    <foreground android:drawable="@drawable/ic_launcher_foreground"/>
</adaptive-icon>
```

### 9. app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml
Same content as ic_launcher.xml

### 10. app/src/main/res/mipmap-*/ic_launcher.xml and ic_launcher_round.xml (hdpi/mdpi/xhdpi/xxhdpi/xxxhdpi)
DELETE all of these XML files from mipmap-* subdirs (they conflict with the anydpi adaptive icon).
Only keep the anydpi-v26 ones.

### 11. app/src/main/res/layout/fragment_dashboard.xml
Completely rewrite with polished dark Templar UI:
- Large status card at top (MaterialCardView, background #141824, cornerRadius 16dp)
  - ImageView with ic_shield (gold tint #C9A84C), 64dp
  - TextView "PROTECTED" / "THREATS FOUND" in large bold text
  - TextView for threat count
- Mode badge (gold background, dark text, rounded)
- Scan Now button (gold background #C9A84C, dark text, rounded corners)
- Acknowledge All + Clear buttons (outlined, gold stroke)
- Indeterminate progress bar (gold color)
- Empty state: ic_shield large icon + "Device is Clean" text
- RecyclerView for threats
- Keep all existing IDs: tvModeBadge, tvThreatCount, btnScanNow, btnAcknowledgeAll, btnClearHistory, progressScan, tvNoThreats, rvThreats

### 12. app/src/main/res/layout/item_threat.xml
Rewrite with glassmorphism-style card:
- MaterialCardView background #141824, cornerRadius 12dp, cardElevation 4dp, strokeColor #C9A84C20, strokeWidth 1dp
- Left severity badge: vertical colored bar (4dp wide, full height)
- Content: title (white bold), app name (gold), explanation (secondary text), recommended action (surface variant bg), Acknowledge button
- Keep all IDs: indicatorBar, tvThreatTitle, tvThreatApp, tvThreatExplanation, tvRecommendedAction, btnAcknowledge, chipSeverity

### 13. app/src/main/res/layout/item_app.xml
Rewrite with app icon support:
- MaterialCardView background #141824, cornerRadius 10dp
- Left: ImageView for app icon (ivAppIcon, 48dp, placeholder ic_apps)
- Right column: app name (tvAppName, white), package name (tvPackageName, secondary), purpose/category (tvPurpose, gold), risk progress bar (progressRisk), score + perm count row
- Keep all existing IDs + add: ivAppIcon, tvPurpose

### 14. app/src/main/res/layout/fragment_app_list.xml
Update styling: dark background, search field dark style, count text secondary color

### 15. app/src/main/res/menu/bottom_nav_menu.xml
Verify icons are correct (ic_shield, ic_apps, ic_network, ic_settings) — no changes needed if correct

### 16. app/src/main/java/com/valente/shieldos/model/AppInfo.kt
Add `purpose: String = "Unknown"` field to data class

### 17. app/src/main/java/com/valente/shieldos/ui/apps/AppInfoAdapter.kt
Full rewrite to:
- Load actual app icon using PackageManager in onBindViewHolder (try/catch null safety)
- Show purpose field (tvPurpose)
- Color-code risk label: Critical=#FF3B30, High=#FF9500, Medium=#FFCC00, Low=#34C759
- Apply gold color to risk progress bar drawable programmatically

### 18. app/src/main/java/com/valente/shieldos/ui/apps/AppListFragment.kt
Update loadApps() to call a local `detectPurpose(packageName)` function and set it on AppInfo:
```kotlin
private fun detectPurpose(packageName: String): String {
    val pkg = packageName.lowercase()
    return when {
        pkg.startsWith("com.android.") || pkg.startsWith("com.google.android.") -> "System"
        listOf("bank","pay","wallet","finance","cash","credit").any { pkg.contains(it) } -> "Banking"
        listOf("message","chat","talk","sms","messenger","signal","whatsapp","telegram").any { pkg.contains(it) } -> "Messaging"
        listOf("browser","chrome","firefox","safari","opera","edge").any { pkg.contains(it) } -> "Browser"
        listOf("camera","photo","gallery","picture","snap").any { pkg.contains(it) } -> "Camera/Photos"
        listOf("shop","amazon","ebay","store","market","commerce").any { pkg.contains(it) } -> "Shopping"
        listOf("social","facebook","instagram","twitter","tiktok","linkedin","reddit").any { pkg.contains(it) } -> "Social Media"
        listOf("game","play","puzzle","arcade").any { pkg.contains(it) } -> "Gaming"
        listOf("music","spotify","podcast","audio","sound").any { pkg.contains(it) } -> "Media"
        listOf("vpn","security","antivirus","protect").any { pkg.contains(it) } -> "Security"
        listOf("mail","email","gmail","outlook").any { pkg.contains(it) } -> "Email"
        else -> "Utility"
    }
}
```
Then in loadApps() after getting apps:
```kotlin
allApps = withContext(Dispatchers.IO) {
    PermissionAnalyzer(requireContext()).getAllAppsInfo().map { app ->
        app.copy(purpose = detectPurpose(app.packageName))
    }
}
```

### 19. app/src/main/java/com/valente/shieldos/ui/dashboard/DashboardFragment.kt
Update:
- Mode names: STANDARD → "Standard Guard", GRAPHENE_OS → "Hardened Guard"
- When threats > 0: set status text to "⚠ THREATS FOUND", red color
- When threats == 0: set status text to "✓ PROTECTED", gold color #C9A84C
- tvNoThreats text: "✓ Your device is clean\nNo active threats detected"

### 20. app/src/main/java/com/valente/shieldos/core/AppMode.kt
Update displayName:
- STANDARD → "Standard Guard"
- GRAPHENE_OS → "Hardened Guard"

### 21. app/src/main/AndroidManifest.xml
- Add foregroundServiceType for NetworkMonitorService:
  ```xml
  android:foregroundServiceType="specialUse"
  ```
  AND add permission:
  ```xml
  <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE"/>
  ```
- Add label change: android:label="Templar Shield" in <application>

### 22. app/src/main/res/values-night/themes.xml
DELETE this file (we use dark theme by default, no night variant needed).

## IMPORTANT RULES
1. Do NOT modify: MalwareSignatures.kt, ThreatScanner.kt, ThreatDatabase.kt, SignatureDao.kt, ThreatDao.kt, SignatureEntity.kt, ThreatEntity.kt, Threat.kt, ThreatSeverity, PermissionAnalyzer.kt, ThreatRepository.kt, ShieldOSApplication.kt, AppBehaviorDetector.kt, GrapheneOSDetector.kt
2. Use vector drawables only — no PNG for icons
3. Kotlin DSL only — no Java
4. Keep ALL existing View IDs (the Kotlin code binds to them via ViewBinding)
5. When adding ivAppIcon and tvPurpose to item_app.xml, also add them to AppInfoAdapter binding
6. Test that all binding references exist before committing
7. The mipmap XML files in hdpi/mdpi/xhdpi/xxhdpi/xxxhdpi dirs must be DELETED (they conflict and cause "circular reference" or "resource not found" errors)

## After All Changes
1. `git add -A`
2. `git commit -m "feat: Templar Shield v1.1.0 - dark theme, Templar branding, app purpose detection, Android 14 fixes"`
3. `git push origin master` (or main — check)
4. Wait for CI: `gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status`
5. Download: `gh run download <RUN_ID> --repo vmar460-dev/shieldos-apk --name debug-apk --dir /home/vm/Downloads/shieldos-v2`
6. Find APK: `find /home/vm/Downloads/shieldos-v2 -name '*.apk' | head -1`
7. Report the APK path

## Common Pitfalls to Avoid
- Do NOT use @mipmap/ic_launcher inside adaptive icon XML (circular reference) — use @drawable/ic_launcher_foreground and @drawable/ic_launcher_background
- ic_launcher_background color must exist in colors.xml
- When deleting mipmap XML files: use `rm` on each one individually
- Chip widget: use setChipBackgroundColorResource or chipBackgroundColor StateList
- VpnService on Android 14: foregroundServiceType="specialUse" + FOREGROUND_SERVICE_SPECIAL_USE permission
- After removing values-night/themes.xml, the DayNight parent in themes.xml must change to Theme.Material3.Dark.NoActionBar (not DayNight)
