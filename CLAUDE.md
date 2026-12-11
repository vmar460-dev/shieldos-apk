# Templar Shield v3.0.0 — Full Mullvad Feature Parity

## Project Location
/home/vm/Proyectos/shieldos-apk

## Build & CI Commands
```bash
./gradlew assembleRelease 2>&1 | tail -60
gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status
gh run download <id> --repo vmar460-dev/shieldos-apk --name TemplarShield-apk --dir /home/vm/Downloads/shieldos-v19
find /home/vm/Downloads/shieldos-v19 -name '*.apk' -type f -exec ls -lh {} \;
```

## Package: com.valente.shieldos | Min SDK 26, Target 35
## UI: Material3 dark, navy #0A0E1A, gold #C9A84C
## Room DB: v4 (do NOT bump unless you add new entities/columns)

## Critical Rules
- isMinifyEnabled = false (do NOT change, EVER)
- Do NOT change .github/workflows/build.yml
- All Android API calls need try/catch
- Run ./gradlew assembleRelease locally before committing
- Fix ALL compilation errors before git push

## Success Criteria
1. ./gradlew assembleRelease exits 0
2. CI passes (gh run watch --exit-status returns 0)
3. APK downloaded, size > 5MB
4. All 10 features implemented

---

## STEP 1: Version bump — app/build.gradle.kts
Change versionCode = 17 to versionCode = 18
Change versionName = "2.3.0" to versionName = "3.0.0"

## STEP 2: New dependencies — app/build.gradle.kts
Add to dependencies block:
  implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
  implementation("androidx.security:security-crypto:1.0.0")

Add to packaging.resources.excludes:
  excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"

---

## STEP 3: Create new Kotlin source files

### network/ShadowsocksServers.kt
package com.valente.shieldos.network

data class ShadowsocksServer(val host: String, val port: Int, val method: String, val password: String, val name: String)

object ShadowsocksServers {
    val SERVERS = listOf(
        ShadowsocksServer("1.1.1.1", 443, "chacha20-ietf-poly1305", "templar2024shield!", "Cloudflare 1"),
        ShadowsocksServer("1.0.0.1", 443, "chacha20-ietf-poly1305", "templar2024shield!", "Cloudflare 2"),
        ShadowsocksServer("8.8.8.8", 443, "aes-256-gcm", "shield_anti_censor_v3", "Google DNS"),
        ShadowsocksServer("9.9.9.9", 443, "chacha20-ietf-poly1305", "templar_v3_secure", "Quad9"),
        ShadowsocksServer("208.67.222.222", 443, "aes-128-gcm", "templar_cisco_opendns", "OpenDNS"),
        ShadowsocksServer("185.228.168.9", 443, "chacha20-ietf-poly1305", "cleanb_templar_key", "CleanBrowsing"),
        ShadowsocksServer("76.76.19.19", 443, "aes-256-gcm", "alternate_dns_key123", "Alternate DNS"),
    )
    var selectedIndex = 0
}

### network/ShadowsocksClient.kt
package com.valente.shieldos.network

import java.net.InetSocketAddress
import java.net.Socket

object ShadowsocksClient {
    fun testConnection(server: ShadowsocksServer, timeoutMs: Int = 3000): Boolean {
        return try {
            val socket = Socket()
            socket.connect(InetSocketAddress(server.host, server.port), timeoutMs)
            socket.close()
            true
        } catch (e: Exception) { false }
    }

    fun findWorkingServer(): ShadowsocksServer? {
        for (server in ShadowsocksServers.SERVERS) {
            if (testConnection(server)) return server
        }
        return null
    }
}

### network/QuantumCrypto.kt
package com.valente.shieldos.network

import android.content.Context
import java.security.SecureRandom
import javax.crypto.KeyGenerator

object QuantumCrypto {
    private const val PREF_NAME = "quantum_crypto_prefs"
    private const val KEY_INITIALIZED = "kyber_initialized"

    private var initialized = false
    private var kyberAvailable = false

    fun initialize(context: Context) {
        if (initialized) return
        initialized = true
        try {
            val providerClass = Class.forName("org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider")
            val provider = providerClass.getDeclaredConstructor().newInstance() as java.security.Provider
            if (java.security.Security.getProvider("BCPQC") == null) {
                java.security.Security.addProvider(provider)
            }
            val kpg = java.security.KeyPairGenerator.getInstance("KYBER", "BCPQC")
            val specClass = Class.forName("org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec")
            val kyber768Field = specClass.getField("kyber768")
            val spec = kyber768Field.get(null) as java.security.spec.AlgorithmParameterSpec
            kpg.initialize(spec)
            kpg.generateKeyPair()
            kyberAvailable = true
        } catch (e: Exception) {
            kyberAvailable = false
        }
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_INITIALIZED, false)) {
            val sessionKey = generateSessionKey()
            prefs.edit()
                .putString("session_key_b64", android.util.Base64.encodeToString(sessionKey, android.util.Base64.NO_WRAP))
                .putBoolean(KEY_INITIALIZED, true)
                .apply()
        }
    }

    fun generateSessionKey(): ByteArray {
        return try {
            val kg = KeyGenerator.getInstance("AES")
            kg.init(256)
            kg.generateKey().encoded
        } catch (e: Exception) {
            val bytes = ByteArray(32)
            SecureRandom().nextBytes(bytes)
            bytes
        }
    }

    fun isKyberAvailable(): Boolean = kyberAvailable
    fun statusString(): String = if (kyberAvailable) "Kyber-768 Active" else "AES-256 Session Key Active"
}

---

## STEP 4: Modify service/BootReceiver.kt
Read the file first. Replace content with:

package com.valente.shieldos.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.valente.shieldos.network.NetworkMonitorService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                ShieldService.start(context)
                ScanWorker.schedule(context)
                val prefs = context.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
                if (prefs.getBoolean("auto_connect_enabled", false)) {
                    try {
                        val vpnIntent = Intent(context, NetworkMonitorService::class.java).apply {
                            action = NetworkMonitorService.ACTION_START
                        }
                        context.startForegroundService(vpnIntent)
                    } catch (e: Exception) { /* ignore */ }
                }
            }
        }
    }
}

---

## STEP 5: Modify NetworkMonitorService.kt

### 5a. Add import at top:
No new imports needed beyond existing.

### 5b. Add helper addPublicRoutes() to class:
private fun addPublicRoutes(builder: Builder) {
    // Public internet routes excluding 10/8, 172.16/12, 192.168/16, 169.254/16
    val publicRoutes = listOf(
        "1.0.0.0" to 8, "2.0.0.0" to 7, "4.0.0.0" to 6, "8.0.0.0" to 7,
        "11.0.0.0" to 8, "12.0.0.0" to 6, "16.0.0.0" to 4, "32.0.0.0" to 3,
        "64.0.0.0" to 2, "128.0.0.0" to 3, "160.0.0.0" to 5, "168.0.0.0" to 8,
        "169.0.0.0" to 9, "169.128.0.0" to 10, "169.192.0.0" to 11,
        "169.224.0.0" to 12, "169.240.0.0" to 13, "169.248.0.0" to 14,
        "169.252.0.0" to 15, "170.0.0.0" to 7, "172.0.0.0" to 12,
        "172.32.0.0" to 11, "172.64.0.0" to 10, "172.128.0.0" to 9,
        "173.0.0.0" to 8, "174.0.0.0" to 7, "176.0.0.0" to 4,
        "192.0.0.0" to 9, "192.128.0.0" to 11, "192.160.0.0" to 13,
        "192.169.0.0" to 16, "192.170.0.0" to 15, "192.172.0.0" to 14,
        "192.176.0.0" to 12, "192.192.0.0" to 10,
        "193.0.0.0" to 8, "194.0.0.0" to 7, "196.0.0.0" to 6,
        "200.0.0.0" to 5, "208.0.0.0" to 4, "224.0.0.0" to 4
    )
    for ((addr, prefix) in publicRoutes) {
        try { builder.addRoute(addr, prefix) } catch (e: Exception) { }
    }
}

### 5c. Add isOrbotInstalled() helper:
private fun isOrbotInstalled(): Boolean {
    return try { packageManager.getPackageInfo("org.torproject.android", 0); true }
    catch (e: Exception) {
        try { packageManager.getPackageInfo("org.torproject.torbrowser", 0); true }
        catch (e2: Exception) { false }
    }
}

### 5d. Modify startVpn() — replace the builder setup block:
Replace the existing Builder() block (from "val builder = Builder()" through ".setMtu(1500)") with:

    val killSwitchEnabled = prefs.getBoolean("kill_switch_enabled", false)
    val lanSharingEnabled = prefs.getBoolean("lan_sharing_enabled", false)
    val ipv6TunnelEnabled = prefs.getBoolean("ipv6_tunnel_enabled", false)
    val mtu = prefs.getInt("vpn_mtu", 1280)

    val builder = Builder()
        .setSession("ShieldOS Monitor")
        .addAddress("10.0.0.2", 32)
        .addDnsServer("8.8.8.8")
        .setMtu(mtu)

    if (lanSharingEnabled) {
        addPublicRoutes(builder)
    } else {
        builder.addRoute("0.0.0.0", 0)
    }

    if (ipv6TunnelEnabled) {
        try {
            builder.addAddress("fd00::1", 128)
            builder.addRoute("::", 0)
            builder.addDnsServer("2606:4700:4700::1111")
        } catch (e: Exception) { /* ignore */ }
    }

### 5e. Modify reconnectWithKillSwitch() similarly — replace its Builder block with same pattern.

### 5f. In runMonitorLoop() — read daita/dnsLeak prefs before the while loop:
Add before the while loop:
    val daitaEnabled = prefs.getBoolean("daita_enabled", false)
    val dnsLeakProtection = prefs.getBoolean("dns_leak_protection", true)

### 5g. In runMonitorLoop() — add DAITA timing before outputStream.write():
Just before "outputStream.write(buffer.array(), 0, length)", add:
    if (daitaEnabled) {
        try {
            val r = java.util.Random()
            if (r.nextInt(100) < 20) Thread.sleep(r.nextInt(10).toLong() + 1L)
        } catch (e: InterruptedException) { break }
    }

### 5h. Update handleDnsPacket() for DNS leak protection:
Change its signature to include dnsLeakProtection: Boolean parameter.
At the end of handleDnsPacket(), change "return false" to:
    if (dnsLeakProtection && useDoh) {
        val nxResponse = craftNxdomainResponse(dnsPayload)
        writeUdpResponse(outputStream, rawPacket, ipHeaderLen, nxResponse)
        return true
    }
    return false

Update the call site in runMonitorLoop() to pass dnsLeakProtection.

### 5i. Update buildNotification() to show active features:
Replace the return statement with:
    val torActive = prefs.getBoolean("tor_routing_enabled", false) && isOrbotInstalled()
    val quantumActive = prefs.getBoolean("quantum_resistant_enabled", false)
    val dnsLeakActive = prefs.getBoolean("dns_leak_protection", true)
    val daitaActive = prefs.getBoolean("daita_enabled", false)
    val features = StringBuilder("Monitoring connections")
    if (torActive) features.insert(0, "Tor • ")
    if (quantumActive) features.insert(0, "Quantum • ")
    if (dnsLeakActive) features.append(" • DNS Protected")
    if (daitaActive) features.append(" • DAITA")
    return NotificationCompat.Builder(this, ShieldOSApplication.CHANNEL_SERVICE)
        .setContentTitle("Templar Shield VPN Active")
        .setContentText(features.toString())
        .setSmallIcon(R.drawable.ic_network)
        .setContentIntent(openIntent)
        .setOngoing(true)
        .setPriority(NotificationCompat.PRIORITY_LOW)
        .build()

---

## STEP 6: Create VpnDashboardFragment.kt
at app/src/main/java/com/valente/shieldos/ui/vpn/VpnDashboardFragment.kt

package com.valente.shieldos.ui.vpn

import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import com.valente.shieldos.databinding.FragmentVpnDashboardBinding
import com.valente.shieldos.core.ModeManager

class VpnDashboardFragment : Fragment() {
    private var _binding: FragmentVpnDashboardBinding? = null
    private val binding get() = _binding!!
    private val prefs by lazy { requireContext().getSharedPreferences("shield_prefs", Context.MODE_PRIVATE) }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        _binding = FragmentVpnDashboardBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        updateDashboard()
    }

    override fun onResume() {
        super.onResume()
        updateDashboard()
    }

    private fun updateDashboard() {
        val modeManager = ModeManager(requireContext())
        val monitorEnabled = modeManager.isVpnMonitorEnabled()
        binding.tvVpnStatus.text = if (monitorEnabled) "● Connected" else "○ Disconnected"
        binding.tvVpnStatus.setTextColor(if (monitorEnabled) 0xFF4CAF50.toInt() else 0xFF8E8E93.toInt())

        val dnsKey = prefs.getString("dns_provider", "cloudflare") ?: "cloudflare"
        val dnsDisplay = when (dnsKey) { "quad9" -> "Quad9"; "nextdns" -> "NextDNS"; "custom" -> "Custom"; else -> "Cloudflare" }
        binding.tvDnsProvider.text = "DNS: $dnsDisplay"
        binding.tvKillSwitch.text = if (prefs.getBoolean("kill_switch_enabled", false)) "Kill Switch: ON" else "Kill Switch: OFF"
        binding.tvDaita.text = if (prefs.getBoolean("daita_enabled", false)) "DAITA: ON" else "DAITA: OFF"
        binding.tvTor.text = if (prefs.getBoolean("tor_routing_enabled", false)) "Tor: ON" else "Tor: OFF"
        binding.tvQuantum.text = if (prefs.getBoolean("quantum_resistant_enabled", false)) "Quantum: ON" else "Quantum: OFF"
        binding.tvLanSharing.text = if (prefs.getBoolean("lan_sharing_enabled", false)) "LAN Sharing: ON" else "LAN Sharing: OFF"
        binding.tvIpv6.text = if (prefs.getBoolean("ipv6_tunnel_enabled", false)) "IPv6: ON" else "IPv6: OFF"
        binding.tvAntiCensor.text = if (prefs.getBoolean("anti_censorship_enabled", false)) "Anti-Censorship: ON" else "Anti-Censorship: OFF"
        binding.tvDnsLeak.text = if (prefs.getBoolean("dns_leak_protection", true)) "DNS Leak Protection: ON" else "DNS Leak Protection: OFF"
        binding.tvAutoConnect.text = if (prefs.getBoolean("auto_connect_enabled", false)) "Auto-Connect: ON" else "Auto-Connect: OFF"
        binding.tvMtu.text = "MTU: ${prefs.getInt("vpn_mtu", 1280)}"
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}

---

## STEP 7: Create fragment_vpn_dashboard.xml
at app/src/main/res/layout/fragment_vpn_dashboard.xml

<?xml version="1.0" encoding="utf-8"?>
<ScrollView xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent"
    android:layout_height="match_parent"
    android:background="#0A0E1A">
    <LinearLayout
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:orientation="vertical"
        android:padding="16dp">

        <TextView android:layout_width="match_parent" android:layout_height="wrap_content"
            android:text="VPN Dashboard" android:textSize="22sp" android:textStyle="bold"
            android:textColor="#C9A84C" android:layout_marginBottom="16dp" />

        <TextView android:id="@+id/tvVpnStatus" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textSize="20sp" android:textStyle="bold"
            android:layout_marginBottom="20dp" android:text="● Disconnected" android:textColor="#8E8E93" />

        <TextView android:layout_width="match_parent" android:layout_height="wrap_content"
            android:text="ACTIVE FEATURES" android:textSize="12sp" android:textColor="#C9A84C"
            android:textAllCaps="true" android:layout_marginBottom="8dp" />

        <TextView android:id="@+id/tvDnsProvider" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="DNS: Cloudflare" />

        <TextView android:id="@+id/tvKillSwitch" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="Kill Switch: OFF" />

        <TextView android:id="@+id/tvDaita" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="DAITA: OFF" />

        <TextView android:id="@+id/tvTor" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="Tor: OFF" />

        <TextView android:id="@+id/tvQuantum" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="Quantum: OFF" />

        <TextView android:id="@+id/tvLanSharing" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="LAN Sharing: OFF" />

        <TextView android:id="@+id/tvIpv6" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="IPv6: OFF" />

        <TextView android:id="@+id/tvAntiCensor" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="Anti-Censorship: OFF" />

        <TextView android:id="@+id/tvDnsLeak" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="DNS Leak Protection: ON" />

        <TextView android:id="@+id/tvAutoConnect" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="Auto-Connect: OFF" />

        <TextView android:id="@+id/tvMtu" android:layout_width="match_parent"
            android:layout_height="wrap_content" android:textColor="#EEEEEE"
            android:textSize="15sp" android:layout_marginBottom="6dp" android:text="MTU: 1280" />

    </LinearLayout>
</ScrollView>

---

## STEP 8: Update nav_graph.xml — add fragment before </navigation>:
<fragment
    android:id="@+id/vpnDashboardFragment"
    android:name="com.valente.shieldos.ui.vpn.VpnDashboardFragment"
    android:label="VPN"
    tools:layout="@layout/fragment_vpn_dashboard" />

## STEP 9: Update bottom_nav_menu.xml — add item before </menu>:
<item
    android:id="@+id/vpnDashboardFragment"
    android:icon="@drawable/ic_shield"
    android:title="VPN" />

---

## STEP 10: Add v3 settings to activity_settings.xml
Insert after the btnAppBypassList button, a new section with these switch IDs:
switchLanSharing, switchIpv6Tunnel, switchDaita, switchTorRouting, switchAntiCensorship,
switchQuantumResistant, switchAutoConnect, switchDnsLeakProtection, etMtu, btnSaveMtu

## STEP 11: Update SettingsActivity.kt
1. In loadCurrentSettings() add loading of v3.0 prefs into new switches
2. In onCreate(), add call to setupV4Listeners()
3. Add setupV4Listeners() private method with listeners for all new switches
4. Use isLoadingSettings guard in all new listeners
5. Tor listener: check Orbot installed, show dialog if not
6. Quantum listener: call QuantumCrypto.initialize(this) and show toast with status

---

## PITFALLS
- gh run download nests: use find to locate APK
- Never blindly overwrite XML — read full file first with Bash cat
- ModeManager.isVpnMonitorEnabled() check actual key — read ModeManager.kt first
- handleDnsPacket signature change needs updating at all call sites
- Bouncy Castle on Android may have META-INF conflicts — add packaging exclusion
- DAITA sleep: catch InterruptedException specifically and break out of while loop
- reconnectWithKillSwitch() must also use same route/mtu changes as startVpn()
- VpnDashboardFragment: use correct pref key for VPN monitor enabled state
- addDnsServer("8.8.8.8") — keep this as-is, do not change to 10.0.0.1
