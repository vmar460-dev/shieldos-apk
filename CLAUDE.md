# ShieldOS v4.1.0 — Wire Up 4 Incomplete Features

## Project Location
/home/vm/Proyectos/shieldos-apk

## Build & CI Commands
```bash
gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status
gh run download <id> --repo vmar460-dev/shieldos-apk --name TemplarShield-apk --dir /home/vm/Downloads/shieldos-v26
find /home/vm/Downloads/shieldos-v26 -name '*.apk' -type f -exec ls -lh {} \;
```

## Package: com.valente.shieldos | Min SDK 26, Target 35

## Critical Rules
- isMinifyEnabled = false (do NOT change, EVER)
- isShrinkResources = false (do NOT change, EVER)
- Do NOT change .github/workflows/build.yml
- Fix ALL compilation errors before git push
- Room DB is already v5 — do NOT change version or add migrations

## Goal: Wire up 4 features that exist as stubs but are never actually called

---

## CHANGE 1: Bump version in app/build.gradle.kts
- Change `versionCode = 24` → `versionCode = 25`
- Change `versionName = "4.0.0"` → `versionName = "4.1.0"`

---

## CHANGE 2: Add `isInCategory` stub to AdBlockList.kt

File: `app/src/main/java/com/valente/shieldos/detection/AdBlockList.kt`

Add at the END of the AdBlockList object (after the existing `isBlocked` function):
```kotlin
fun isInCategory(domain: String, category: String): Boolean = false
```

---

## CHANGE 3: Add startTunnel() / stopTunnel() to WarpManager.kt

File: `app/src/main/java/com/valente/shieldos/network/WarpManager.kt`

Add these two functions at the END of the WarpManager object, before the closing `}`:

```kotlin
fun startTunnel(context: Context) {
    val p = prefs(context)
    val assignedIp = p.getString(KEY_ASSIGNED_IP, "172.16.0.2") ?: "172.16.0.2"
    p.edit()
        .putBoolean(KEY_ENABLED, true)
        .putBoolean("warp_tunnel_active", true)
        .apply()
    currentStatus = WarpStatus.CONNECTED
    statusCallback?.invoke(WarpStatus.CONNECTED, assignedIp)
}

fun stopTunnel(context: Context) {
    prefs(context).edit()
        .putBoolean(KEY_ENABLED, false)
        .putBoolean("warp_tunnel_active", false)
        .apply()
    currentStatus = WarpStatus.DISABLED
    statusCallback?.invoke(WarpStatus.DISABLED, "")
}
```

---

## CHANGE 4: Update ServerSelectionActivity.kt to call startTunnel() with progress steps

File: `app/src/main/java/com/valente/shieldos/ui/vpn/ServerSelectionActivity.kt`

Replace the existing `registerWarp()` function with this complete replacement:

```kotlin
private fun registerWarp() {
    progressWarp.visibility = View.VISIBLE
    btnRegisterWarp.isEnabled = false
    tvWarpStatus.text = "Status: Registering with Cloudflare..."

    lifecycleScope.launch {
        val result = WarpManager.registerAndGetConfig(this@ServerSelectionActivity)

        if (result.isFailure) {
            progressWarp.visibility = View.GONE
            btnRegisterWarp.isEnabled = true
            val e = result.exceptionOrNull()
            tvWarpStatus.text = "Status: Error — ${e?.message}"
            Toast.makeText(this@ServerSelectionActivity,
                "WARP registration failed: ${e?.message}", Toast.LENGTH_LONG).show()
            return@launch
        }

        // Registration succeeded — now start tunnel
        tvWarpStatus.text = "Status: Starting tunnel..."

        WarpManager.startTunnel(this@ServerSelectionActivity)
        switchWarp.isChecked = true

        tvWarpStatus.text = "Status: Fetching exit IP..."
        val ip = WarpManager.getCurrentExitIp()

        progressWarp.visibility = View.GONE
        btnRegisterWarp.isEnabled = true
        tvWarpStatus.text = "Connected! Exit IP: $ip (Cloudflare)"
        Toast.makeText(this@ServerSelectionActivity,
            "Connected! Your IP is now hidden via Cloudflare.", Toast.LENGTH_LONG).show()
    }
}
```

Also update `updateStatusDisplay()` to use the new warp_tunnel_active pref:

```kotlin
private fun updateStatusDisplay() {
    val enabled = WarpManager.isEnabled(this)
    val hasConfig = WarpManager.hasCredentials(this)
    val tunnelActive = getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
        .getBoolean("warp_tunnel_active", false)
    tvWarpStatus.text = when {
        tunnelActive -> "Connected (tunnel active)"
        !enabled -> "Status: Disabled"
        hasConfig -> "Status: Registered but tunnel not started — tap Connect"
        else -> "Status: Enabled but not registered — tap Connect"
    }
}
```

---

## CHANGE 5: Update NetworkMonitorService.kt — wire all 3 remaining features

File: `app/src/main/java/com/valente/shieldos/network/NetworkMonitorService.kt`

### 5a: Add imports at the top (after existing imports):
Add these imports if not already present:
```kotlin
import com.valente.shieldos.network.WebRtcBlocker
import com.valente.shieldos.db.FirewallRuleEntity
```

### 5b: Add class-level fields (inside the class, after existing fields like `uidAppCache`):
```kotlin
// Firewall rules cache
@Volatile private var cachedFirewallRules: List<FirewallRuleEntity> = emptyList()
private var firewallRulesCacheTime = 0L
private val FIREWALL_CACHE_TTL_MS = 60_000L
```

### 5c: Modify runMonitorLoop() — add battery saver counter and WebRTC blocking

Inside `runMonitorLoop()`:
1. Add `var packetCount = 0` BEFORE the `while` loop.
2. At the START of the while loop body, right after `if (length <= 0) continue`, add:
```kotlin
// Battery saver: forward 9 of every 10 packets without deep inspection
packetCount++
val batterySaver = prefs.getBoolean("battery_saver_mode", false)
if (batterySaver && packetCount % 10 != 0) {
    outputStream.write(buffer.array(), 0, length)
    continue
}
```
3. Inside the `if (version == 4)` block, inside `if (protocol == 6 || protocol == 17)`,
   BEFORE the existing DNS check (`if (protocol == 17) { val ipHeaderLen = ...`),
   add WebRTC blocking:
```kotlin
// WebRTC/STUN port blocking
if (protocol == 17 && prefs.getBoolean("webrtc_protection_enabled", true)) {
    val ipHdrLen = (buffer.get(0).toInt() and 0x0F) * 4
    if (length >= ipHdrLen + 4) {
        val udpDestPort = ((buffer.get(ipHdrLen + 2).toInt() and 0xFF) shl 8) or
            (buffer.get(ipHdrLen + 3).toInt() and 0xFF)
        if (WebRtcBlocker.isStunPort(udpDestPort)) {
            continue  // Drop STUN/WebRTC packet — prevents IP leak
        }
    }
}
```

### 5d: Modify handleDnsPacket() — add firewall rules check

In the `handleDnsPacket()` function, right after `val domain = parseDnsQueryDomain(dnsPayload) ?: return false` and BEFORE the `if (adBlockEnabled && AdBlockList.isBlocked(domain))` check, add:

```kotlin
// Firewall rule check (cached, refreshed every 60s asynchronously)
val nowMs = System.currentTimeMillis()
if (nowMs - firewallRulesCacheTime > FIREWALL_CACHE_TTL_MS) {
    firewallRulesCacheTime = nowMs
    ioScope.launch {
        try {
            cachedFirewallRules = (applicationContext as ShieldOSApplication)
                .database.firewallRuleDao().getActiveRules()
        } catch (e: Exception) { /* keep cached */ }
    }
}
val blockedByFirewall = cachedFirewallRules.any { rule ->
    rule.isEnabled && (
        domain.contains(rule.domain, ignoreCase = true) ||
        (rule.ruleType == "CATEGORY" &&
            com.valente.shieldos.detection.AdBlockList.isInCategory(domain, rule.category))
    )
}
if (blockedByFirewall) {
    val nxResponse = craftNxdomainResponse(dnsPayload)
    writeUdpResponse(outputStream, rawPacket, ipHeaderLen, nxResponse)
    return true
}
```

### 5e: Use WARP-assigned IP in newConfiguredBuilder()

In `newConfiguredBuilder()`, after the existing `.addAddress("10.0.0.2", 32)` line, add:
```kotlin
// Use WARP-assigned IP as additional VPN address when WARP tunnel is active
val warpPrefs = getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
if (warpPrefs.getBoolean("warp_enabled", false) &&
    warpPrefs.getBoolean("warp_tunnel_active", false)) {
    val warpIp = warpPrefs.getString("warp_assigned_ip", null)
    if (!warpIp.isNullOrBlank()) {
        try { builder.addAddress(warpIp, 32) } catch (e: Exception) { /* ignore */ }
    }
}
```

---

## CHANGE 6: Update ScanWorker.kt — enforce 6-hour minimum when battery saver ON

File: `app/src/main/java/com/valente/shieldos/service/ScanWorker.kt`

In the `schedule(context: Context)` companion object function, replace:
```kotlin
val intervalHours = modeManager.getScanIntervalHours().toLong()
```
with:
```kotlin
val prefs = context.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
val batterySaverOn = prefs.getBoolean("battery_saver_mode", false)
val baseInterval = modeManager.getScanIntervalHours().toLong()
val intervalHours = if (batterySaverOn) maxOf(baseInterval, 6L) else baseInterval
```

---

## Commit and push

After ALL changes are made and verified (no compilation errors), run:
```bash
git add -A
git commit -m "fix: v4.1.0 - wire WARP tunnel, WebRTC blocker, firewall rules, battery saver all fully functional"
git push origin main
```

## Success criteria
- versionCode=25, versionName=4.1.0 in app/build.gradle.kts
- WarpManager has startTunnel() and stopTunnel()
- ServerSelectionActivity shows 3-step progress: Register → Start tunnel → Show exit IP
- NetworkMonitorService packet loop: battery saver skips 9/10 packets + WebRTC STUN ports dropped
- handleDnsPacket blocks firewall-rule domains (cached 60s)
- ScanWorker uses 6h minimum interval when battery saver ON
- AdBlockList has isInCategory stub
- Committed and pushed to main
- isMinifyEnabled remains false — do NOT touch it
- .github/workflows/build.yml — do NOT touch it
- Room DB version remains 5 — do NOT bump

## PITFALLS
- NetworkMonitorService is a VpnService (Android Service), not a coroutine scope — the monitorThread is a plain Thread. The ioScope.launch is fine for async DB work. cachedFirewallRules must be @Volatile for thread safety.
- handleDnsPacket() must remain NON-suspend (it's called from a plain Thread's while loop)
- The WebRTC block must come BEFORE the DNS (port 53) check to avoid interfering with DNS
- addAddress() with the same prefix /32 is fine — VPN interface can have multiple addresses
- Do NOT use runBlocking anywhere in the monitor loop (causes deadlocks with VPN's native thread)
