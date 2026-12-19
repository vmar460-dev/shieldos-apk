package com.valente.shieldos.network

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.db.BlockedQueryEntity
import com.valente.shieldos.db.FirewallRuleEntity
import com.valente.shieldos.db.NetworkEventEntity
import com.valente.shieldos.detection.AdBlockList
import com.valente.shieldos.detection.ThreatIntelligence
import com.valente.shieldos.network.WebRtcBlocker
import com.valente.shieldos.ui.vpn.VpnBypassActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local VPN service that intercepts traffic to monitor connections.
 * v2.3.0: Kill switch, Encrypted DNS (DoH), Ad/Tracker blocking, Per-app bypass.
 * v3.0.0: LAN sharing routes, IPv6 tunnel, custom MTU, DAITA timing, DNS leak protection.
 */
class NetworkMonitorService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val isRunning = AtomicBoolean(false)
    private var monitorThread: Thread? = null
    private val blockedPackages = mutableSetOf<String>()

    // v6.1.0: Local proxy for combined WARP + inspection mode
    private var warpLocalProxy: WarpLocalProxy? = null

    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lastLogged = HashMap<String, Long>()
    private val uidAppCache = HashMap<Int, Pair<String, String>>()

    // Firewall rules cache
    @Volatile private var cachedFirewallRules: List<FirewallRuleEntity> = emptyList()
    private var firewallRulesCacheTime = 0L
    private val FIREWALL_CACHE_TTL_MS = 60_000L

    private val dohClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(2, TimeUnit.SECONDS)   // fail fast — don't block DNS for 5s
            .readTimeout(3, TimeUnit.SECONDS)
            .build()
    }

    companion object {
        const val ACTION_START = "com.valente.shieldos.START_VPN"
        const val ACTION_STOP = "com.valente.shieldos.STOP_VPN"
        private const val NOTIFICATION_ID = 1002
        private const val NOTIFICATION_ID_KILLSWITCH = 1003
        private const val LOG_THROTTLE_MS = 60_000L
        private const val EVENT_RETENTION_MS = 7L * 24 * 60 * 60 * 1000
        private const val RECONNECT_DELAY_MS = 5_000L
        private const val MAX_RECONNECT_ATTEMPTS = 20
        private val UNKNOWN_APP = "unknown" to "Unknown App"

        private const val DOH_CLOUDFLARE = "https://1.1.1.1/dns-query"
        private const val DOH_QUAD9 = "https://dns.quad9.net/dns-query"
        private const val DOH_NEXTDNS = "https://dns.nextdns.io/dns-query"
    }

    private val prefs by lazy { getSharedPreferences("shield_prefs", Context.MODE_PRIVATE) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                START_NOT_STICKY
            }
            else -> {
                startVpn()
                START_STICKY
            }
        }
    }

    private fun getDohEndpoint(): String {
        return when (prefs.getString("dns_provider", "cloudflare")) {
            "quad9" -> DOH_QUAD9
            "nextdns" -> DOH_NEXTDNS
            "custom" -> prefs.getString("dns_custom_url", DOH_CLOUDFLARE) ?: DOH_CLOUDFLARE
            else -> DOH_CLOUDFLARE
        }
    }

    private fun getBypassList(): List<String> {
        val json = prefs.getString(VpnBypassActivity.PREF_BYPASS_LIST, null) ?: return emptyList()
        return try {
            val arr = JSONArray(json)
            (0 until arr.length()).map { arr.getString(it) }
        } catch (e: Exception) {
            emptyList()
        }
    }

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

    private fun isOrbotInstalled(): Boolean {
        return try { packageManager.getPackageInfo("org.torproject.android", 0); true }
        catch (e: Exception) {
            try { packageManager.getPackageInfo("org.torproject.torbrowser", 0); true }
            catch (e2: Exception) { false }
        }
    }

    /** Builder with address, DNS, MTU, LAN-sharing routes and IPv6 applied (shared by start + reconnect). */
    private fun newConfiguredBuilder(): Builder {
        val lanSharingEnabled = prefs.getBoolean("lan_sharing_enabled", false)
        val ipv6TunnelEnabled = prefs.getBoolean("ipv6_tunnel_enabled", false)
        val mtu = prefs.getInt("vpn_mtu", 1280).coerceIn(1280, 1500)

        // Use system DNS by default — do NOT set a custom DNS server.
        // Setting 8.8.8.8 forces all DNS through Google even if user wants system DNS.
        // Only add DNS servers when DoH provider is explicitly selected.
        val builder = Builder()
            .setSession("ShieldOS Monitor")
            .addAddress("10.0.0.2", 32)
            .setMtu(mtu)

        // Use WARP-assigned IP as additional VPN address when WARP tunnel is connected
        if (WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTED) {
            val warpPrefs = getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
            val warpIp = warpPrefs.getString("warp_assigned_ip", null)
            if (!warpIp.isNullOrBlank()) {
                try { builder.addAddress(warpIp, 32) } catch (e: Exception) { /* ignore */ }
            }
        }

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
        return builder
    }

    private fun startVpn() {
        if (isRunning.get()) return

        val killSwitchEnabled = prefs.getBoolean("kill_switch_enabled", false)
        val builder = newConfiguredBuilder()

        if (killSwitchEnabled) {
            try { builder.setBlocking(true) } catch (e: Exception) { /* ignore */ }
        }

        // Auto-bypass: proxy/VPN apps that need direct access to work
        val autoBypass = listOf(
            // ── Other VPN/proxy apps (can't be double-tunneled) ───────────────
            "net.mullvad.mullvadvpn",
            "com.shadowsocks", "com.github.shadowsocks",
            "com.v2ray.ang", "org.torproject.android", "org.torproject.torbrowser",
            "com.wireguard.android", "de.blinkt.openvpn",
            "com.expressvpn.vpn", "com.nordvpn.android", "com.privateinternetaccess.android",
            "com.protonvpn.android", "com.tunnelbear.android", "com.windscribe.vpn",
            // ── Browsers ─────────────────────────────────────────────────────
            "com.android.chrome", "org.mozilla.firefox", "com.brave.browser",
            "com.duckduckgo.mobile.android", "us.spotco.fennec_dos",
            "org.mozilla.fennec_fdroid", "org.mozilla.focus", "org.chromium.chrome",
            "com.microsoft.bing", "com.opera.browser", "com.opera.mini.native",
            "com.sec.android.app.sbrowser",           // Samsung Internet
            "com.UCMobile.intl",                      // UC Browser
            // ── AI / Chat ─────────────────────────────────────────────────────
            "com.openai.chatgpt", "com.openai.android",
            "com.valente.hermeschat",                 // HermesChat itself
            // ── Social / Messaging ────────────────────────────────────────────
            "org.thoughtcrime.securesms",             // Signal
            "org.telegram.messenger", "org.telegram.messenger.web",
            "com.whatsapp", "com.whatsapp.w4b",
            "com.facebook.orca",                      // Messenger
            "com.facebook.katana",                    // Facebook
            "com.instagram.android",                  // Instagram
            "com.twitter.android", "com.X.android",  // X/Twitter
            "com.snapchat.android",                   // Snapchat
            "com.discord",                            // Discord
            "com.reddit.frontpage",                   // Reddit
            "com.linkedin.android",                   // LinkedIn
            "com.tiktok.android",                     // TikTok
            // ── Email ─────────────────────────────────────────────────────────
            "com.google.android.gm",                  // Gmail
            "com.microsoft.outlook",                  // Outlook
            "eu.faircode.email",                      // FairEmail
            "com.tutanota", "com.protonmail.protonmail",
            // ── Maps / Navigation ─────────────────────────────────────────────
            "com.google.android.apps.maps",
            "app.organicmaps", "net.osmand", "net.osmand.plus",
            "com.waze",
            // ── Streaming ─────────────────────────────────────────────────────
            "com.netflix.mediaclient",
            "com.spotify.music",
            "com.google.android.youtube",
            "org.schabi.newpipe",                     // NewPipe
            "com.amazon.avod.thirdpartyclient",       // Amazon Prime Video
            "com.disney.disneyplus",                  // Disney+
            "com.hbo.hbonow",                         // HBO Max
            "com.apple.android.music",                // Apple Music
            "com.soundcloud.android",                 // SoundCloud
            "it.vfsfitvnm.vimusic",                   // InnerTune
            // ── Video calls ───────────────────────────────────────────────────
            "com.microsoft.teams",
            "us.zoom.videomeetings",
            "com.zoom.videomeetings",
            "org.jitsi.meet",
            "com.google.android.apps.meetings",
            "com.google.android.apps.tachyon",
            // ── Banking / Finance ─────────────────────────────────────────────
            "com.chase.sig.android", "com.bankofamerica.digitalbanking",
            "com.wellsfargo.mobile.app", "com.citibank.mobile",
            "com.usbank.mobilebanking", "com.discover.mobile",
            "com.paypal.android.p2pmobile", "com.venmo", "com.squareup.cash",
            "com.robinhood.android", "com.coinbase.android",
            // ── Shopping / Services ───────────────────────────────────────────
            "com.amazon.mShop.android.shopping",
            "com.ubercab", "com.lyft.android",
            "com.grubhub.android", "com.doordash.driverapp",
            "com.airbnb.android",
            // ── Productivity ──────────────────────────────────────────────────
            "com.microsoft.office.word", "com.microsoft.office.excel",
            "com.microsoft.office.powerpoint", "com.microsoft.office.outlook",
            "com.adobe.reader",
            "com.dropbox.android", "com.google.android.apps.docs",
            "com.google.android.apps.drive",
            "com.slack", "com.atlassian.android.jira.core",
            // ── System / essential ────────────────────────────────────────────
            "com.android.vending",                    // Play Store
            "com.aurora.store",                       // Aurora Store
            "org.fdroid.fdroid",                      // F-Droid
            "com.android.systemui", "com.android.settings",
            "com.google.android.gms",                 // Play Services (keeps system working)
            "com.google.android.gsf"                  // Google Services Framework
        )
        for (pkg in autoBypass) {
            try { builder.addDisallowedApplication(pkg) } catch (e: Exception) { /* not installed */ }
        }

        // Apply per-app bypass list from prefs
        for (pkg in getBypassList()) {
            try { builder.addDisallowedApplication(pkg) } catch (e: Exception) { /* ignore */ }
        }

        // Always exclude ourselves
        try { builder.addDisallowedApplication(packageName) } catch (e: Exception) { /* ignore */ }

        vpnInterface = builder.establish() ?: return
        isRunning.set(true)

        // v6.1.0: Start local proxy if combined mode is active
        val combinedMode = prefs.getBoolean("warp_combined_mode", false)
        if (combinedMode) {
            warpLocalProxy = WarpLocalProxy(this).also { it.start() }
        }

        startForeground(NOTIFICATION_ID, buildNotification())

        try {
            ThreatIntelligence.loadBlockedIps(this)
            ioScope.launch {
                try {
                    (applicationContext as ShieldOSApplication).database.networkEventDao()
                        .deleteOlderThan(System.currentTimeMillis() - EVENT_RETENTION_MS)
                } catch (e: Exception) { /* ignore */ }
            }
        } catch (e: Exception) { /* ignore */ }

        monitorThread = Thread { runMonitorLoop() }.also { it.start() }
    }

    private fun stopVpn() {
        isRunning.set(false)
        // v6.1.0: Stop local proxy
        warpLocalProxy?.stop()
        warpLocalProxy = null
        monitorThread?.interrupt()
        vpnInterface?.close()
        vpnInterface = null
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (e: Exception) { /* ignore */ }
        dismissKillSwitchNotification()
        stopSelf()
    }

    private fun runMonitorLoop() {
        val pfd = vpnInterface ?: return
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteBuffer.allocate(32767)
        val dohEndpoint = getDohEndpoint()
        val adBlockEnabled = prefs.getBoolean("ad_block_enabled", true)
        // Default to "system" DNS — VPN monitors traffic but does NOT intercept DNS.
        // This keeps all apps working. User can switch to cloudflare/quad9 in settings for DoH.
        val dnsProvider = prefs.getString("dns_provider", "system") ?: "system"
        val useDoh = dnsProvider != "system"
        val daitaEnabled = prefs.getBoolean("daita_enabled", false)
        // dns_leak_protection default is FALSE — apps work normally.
        // Users who want strict DNS-over-HTTPS can enable it in settings.
        // When OFF: DNS queries pass through normally (no NXDOMAIN on DoH failure).
        val dnsLeakProtection = prefs.getBoolean("dns_leak_protection", false)
        val daitaRandom = java.util.Random()
        var packetCount = 0

        while (isRunning.get() && !Thread.currentThread().isInterrupted) {
            try {
                buffer.clear()
                val length = inputStream.read(buffer.array())
                if (length <= 0) continue

                // Battery saver: forward 9 of every 10 packets without deep inspection
                packetCount++
                val batterySaver = prefs.getBoolean("battery_saver_mode", false)
                if (batterySaver && packetCount % 10 != 0) {
                    outputStream.write(buffer.array(), 0, length)
                    continue
                }
                buffer.limit(length)

                val version = (buffer.get(0).toInt() shr 4) and 0xF
                if (version == 4) {
                    val protocol = buffer.get(9).toInt() and 0xFF
                    if (protocol == 6 || protocol == 17) {
                        val destIp = "%d.%d.%d.%d".format(
                            buffer.get(16).toInt() and 0xFF,
                            buffer.get(17).toInt() and 0xFF,
                            buffer.get(18).toInt() and 0xFF,
                            buffer.get(19).toInt() and 0xFF
                        )
                        VpnMonitor.recordConnection(destIp, protocol)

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

                        // Intercept DNS: UDP packets to port 53
                        if (protocol == 17) {
                            val ipHeaderLen = (buffer.get(0).toInt() and 0x0F) * 4
                            if (length >= ipHeaderLen + 4) {
                                val destPort = ((buffer.get(ipHeaderLen + 2).toInt() and 0xFF) shl 8) or
                                    (buffer.get(ipHeaderLen + 3).toInt() and 0xFF)
                                if (destPort == 53) {
                                    val dnsPayloadOffset = ipHeaderLen + 8 // 8-byte UDP header
                                    if (length > dnsPayloadOffset) {
                                        val dnsPayload = buffer.array().copyOfRange(dnsPayloadOffset, length)
                                        val handled = handleDnsPacket(
                                            dnsPayload, outputStream, buffer.array(), length,
                                            ipHeaderLen, dnsPayloadOffset, adBlockEnabled, useDoh, dohEndpoint,
                                            dnsLeakProtection
                                        )
                                        if (handled) continue
                                    }
                                }
                            }
                        }
                    }
                }

                val blocked = try {
                    recordNetworkEvent(buffer, length)
                } catch (e: Exception) {
                    false
                }
                if (blocked) continue

                if (daitaEnabled) {
                    try {
                        if (daitaRandom.nextInt(100) < 20) Thread.sleep(daitaRandom.nextInt(10).toLong() + 1L)
                    } catch (e: InterruptedException) { break }
                }

                // v6.1.0: Combined WARP mode — redirect port 80/443 TCP SYNs to local proxy
                val proxy = warpLocalProxy
                if (proxy != null && version == 4) {
                    val proxyPort = WarpLocalProxy.proxyPort
                    if (proxyPort > 0) {
                        val proto = buffer.get(9).toInt() and 0xFF
                        if (proto == 6) { // TCP only
                            val ipHdrLen = (buffer.get(0).toInt() and 0x0F) * 4
                            if (length >= ipHdrLen + 20) {
                                val dstPort = ((buffer.get(ipHdrLen + 2).toInt() and 0xFF) shl 8) or
                                    (buffer.get(ipHdrLen + 3).toInt() and 0xFF)
                                val tcpFlags = buffer.get(ipHdrLen + 13).toInt() and 0xFF
                                val isSyn = (tcpFlags and 0x02) != 0 && (tcpFlags and 0x10) == 0
                                if ((dstPort == 80 || dstPort == 443) && isSyn) {
                                    val d1 = buffer.get(16).toInt() and 0xFF
                                    val d2 = buffer.get(17).toInt() and 0xFF
                                    val d3 = buffer.get(18).toInt() and 0xFF
                                    val d4 = buffer.get(19).toInt() and 0xFF
                                    // Skip private/loopback/link-local IPs
                                    val isPrivate = d1 == 10 ||
                                        (d1 == 172 && d2 in 16..31) ||
                                        (d1 == 192 && d2 == 168) ||
                                        d1 == 127 || d1 == 0 ||
                                        (d1 == 169 && d2 == 254)
                                    if (!isPrivate) {
                                        val origDstIp = "$d1.$d2.$d3.$d4"
                                        val srcPort = ((buffer.get(ipHdrLen).toInt() and 0xFF) shl 8) or
                                            (buffer.get(ipHdrLen + 1).toInt() and 0xFF)
                                        // Store original destination for the proxy to look up
                                        WarpLocalProxy.connectionTable[srcPort] = origDstIp to dstPort
                                        // Rewrite packet: dst IP → 127.0.0.1, dst port → proxyPort
                                        val pkt = buffer.array().copyOfRange(0, length)
                                        pkt[16] = 127; pkt[17] = 0; pkt[18] = 0; pkt[19] = 1
                                        pkt[ipHdrLen + 2] = ((proxyPort shr 8) and 0xFF).toByte()
                                        pkt[ipHdrLen + 3] = (proxyPort and 0xFF).toByte()
                                        // Recalculate IP header checksum
                                        pkt[10] = 0; pkt[11] = 0
                                        val cksum = ipChecksum(pkt, ipHdrLen)
                                        pkt[10] = ((cksum shr 8) and 0xFF).toByte()
                                        pkt[11] = (cksum and 0xFF).toByte()
                                        // Clear TCP checksum (TUN interface accepts without it)
                                        pkt[ipHdrLen + 16] = 0; pkt[ipHdrLen + 17] = 0
                                        outputStream.write(pkt, 0, length)
                                        continue
                                    }
                                }
                            }
                        }
                    }
                }

                outputStream.write(buffer.array(), 0, length)
            } catch (e: InterruptedException) {
                break
            } catch (e: Exception) {
                if (!isRunning.get()) break
                // Check if kill switch should block internet and try to reconnect
                val killSwitchOn = prefs.getBoolean("kill_switch_enabled", false)
                if (killSwitchOn) {
                    showKillSwitchNotification()
                    reconnectWithKillSwitch()
                    break
                }
            }
        }
    }

    private fun handleDnsPacket(
        dnsPayload: ByteArray,
        outputStream: FileOutputStream,
        rawPacket: ByteArray,
        packetLen: Int,
        ipHeaderLen: Int,
        dnsPayloadOffset: Int,
        adBlockEnabled: Boolean,
        useDoh: Boolean,
        dohEndpoint: String,
        dnsLeakProtection: Boolean
    ): Boolean {
        val domain = parseDnsQueryDomain(dnsPayload) ?: return false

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
                // CATEGORY rules are stored with an empty domain; "".contains-match would block everything
                (rule.domain.isNotBlank() && domain.contains(rule.domain, ignoreCase = true)) ||
                (rule.ruleType == "CATEGORY" &&
                    com.valente.shieldos.detection.AdBlockList.isInCategory(domain, rule.category))
            )
        }
        if (blockedByFirewall) {
            val nxResponse = craftNxdomainResponse(dnsPayload)
            writeUdpResponse(outputStream, rawPacket, ipHeaderLen, nxResponse)
            return true
        }

        if (adBlockEnabled && AdBlockList.isBlocked(domain)) {
            val nxResponse = craftNxdomainResponse(dnsPayload)
            writeUdpResponse(outputStream, rawPacket, ipHeaderLen, nxResponse)
            ioScope.launch {
                try {
                    val app = applicationContext as ShieldOSApplication
                    app.database.blockedQueryDao().insert(BlockedQueryEntity(domain = domain))
                } catch (e: Exception) { /* ignore */ }
            }
            return true
        }

        if (useDoh) {
            val dohResponse = try {
                resolveDoh(dnsPayload, dohEndpoint)
            } catch (e: Exception) {
                null
            }
            if (dohResponse != null) {
                writeUdpResponse(outputStream, rawPacket, ipHeaderLen, dohResponse)
                return true
            }
        }

        // DoH failed: fall back to system DNS instead of blocking (prevents total connectivity loss)
        if (dnsLeakProtection && useDoh) {
            // Only block if explicitly configured — default is to fall through to system DNS
            if (prefs.getBoolean("strict_dns_block_on_doh_fail", false)) {
                val nxResponse = craftNxdomainResponse(dnsPayload)
                writeUdpResponse(outputStream, rawPacket, ipHeaderLen, nxResponse)
                return true
            }
        }
        return false
    }

    private fun parseDnsQueryDomain(dnsPayload: ByteArray): String? {
        if (dnsPayload.size < 12) return null
        var idx = 12
        val sb = StringBuilder()
        while (idx < dnsPayload.size) {
            val len = dnsPayload[idx].toInt() and 0xFF
            if (len == 0) break
            if (idx + 1 + len > dnsPayload.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(dnsPayload, idx + 1, len, Charsets.US_ASCII))
            idx += 1 + len
        }
        return if (sb.isEmpty()) null else sb.toString().lowercase()
    }

    private fun craftNxdomainResponse(query: ByteArray): ByteArray {
        if (query.size < 12) return query
        val response = query.copyOf()
        response[2] = (response[2].toInt() or 0x80).toByte()          // QR = 1 (response)
        response[3] = ((response[3].toInt() and 0xF0) or 0x03).toByte() // RCODE = 3 (NXDOMAIN)
        response[6] = 0; response[7] = 0   // ANCOUNT = 0
        response[8] = 0; response[9] = 0   // NSCOUNT = 0
        response[10] = 0; response[11] = 0 // ARCOUNT = 0
        return response
    }

    private fun writeUdpResponse(
        outputStream: FileOutputStream,
        originalPacket: ByteArray,
        ipHeaderLen: Int,
        dnsResponsePayload: ByteArray
    ) {
        try {
            val udpLen = 8 + dnsResponsePayload.size
            val totalLen = ipHeaderLen + udpLen
            val packet = ByteArray(totalLen)

            // Copy IP header from original, then patch it
            System.arraycopy(originalPacket, 0, packet, 0, ipHeaderLen)
            packet[2] = ((totalLen shr 8) and 0xFF).toByte()
            packet[3] = (totalLen and 0xFF).toByte()
            // Swap src/dest IP
            System.arraycopy(originalPacket, 12, packet, 16, 4)
            System.arraycopy(originalPacket, 16, packet, 12, 4)
            packet[10] = 0; packet[11] = 0 // Clear IP checksum

            // UDP header: swap ports
            packet[ipHeaderLen + 0] = originalPacket[ipHeaderLen + 2]
            packet[ipHeaderLen + 1] = originalPacket[ipHeaderLen + 3]
            packet[ipHeaderLen + 2] = originalPacket[ipHeaderLen + 0]
            packet[ipHeaderLen + 3] = originalPacket[ipHeaderLen + 1]
            packet[ipHeaderLen + 4] = ((udpLen shr 8) and 0xFF).toByte()
            packet[ipHeaderLen + 5] = (udpLen and 0xFF).toByte()
            packet[ipHeaderLen + 6] = 0
            packet[ipHeaderLen + 7] = 0

            System.arraycopy(dnsResponsePayload, 0, packet, ipHeaderLen + 8, dnsResponsePayload.size)
            outputStream.write(packet)
        } catch (e: Exception) { /* ignore — original packet will be forwarded */ }
    }

    private fun resolveDoh(dnsQueryBytes: ByteArray, dohEndpoint: String): ByteArray? {
        val requestBody = dnsQueryBytes.toRequestBody("application/dns-message".toMediaType())
        val request = Request.Builder()
            .url(dohEndpoint)
            .post(requestBody)
            .header("Accept", "application/dns-message")
            .build()
        return dohClient.newCall(request).execute().use { response ->
            if (response.isSuccessful) response.body?.bytes() else null
        }
    }

    private fun reconnectWithKillSwitch() {
        Thread {
            var attempts = 0
            while (isRunning.get() && attempts < MAX_RECONNECT_ATTEMPTS) {
                attempts++
                try { Thread.sleep(RECONNECT_DELAY_MS) } catch (e: InterruptedException) { break }
                if (!isRunning.get()) break
                try {
                    val killSwitchEnabled = prefs.getBoolean("kill_switch_enabled", false)
                    val builder = newConfiguredBuilder()

                    if (killSwitchEnabled) {
                        try { builder.setBlocking(true) } catch (e: Exception) { /* ignore */ }
                    }
                    for (pkg in getBypassList()) {
                        try { builder.addDisallowedApplication(pkg) } catch (e: Exception) { /* ignore */ }
                    }
                    try { builder.addDisallowedApplication(packageName) } catch (e: Exception) { /* ignore */ }

                    val newInterface = builder.establish()
                    if (newInterface != null) {
                        vpnInterface?.close()
                        vpnInterface = newInterface
                        dismissKillSwitchNotification()
                        startForeground(NOTIFICATION_ID, buildNotification())
                        monitorThread = Thread { runMonitorLoop() }.also { it.start() }
                        return@Thread
                    }
                } catch (e: Exception) {
                    // Try again after delay
                }
            }
            // Max attempts reached
            if (isRunning.get()) {
                isRunning.set(false)
                try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (e: Exception) { /* ignore */ }
                dismissKillSwitchNotification()
                stopSelf()
            }
        }.start()
    }

    private fun showKillSwitchNotification() {
        try {
            val openIntent = PendingIntent.getActivity(
                this, 1,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val notification = NotificationCompat.Builder(this, ShieldOSApplication.CHANNEL_SERVICE)
                .setContentTitle("Kill Switch Active — Internet Blocked")
                .setContentText("VPN dropped. Reconnecting… All internet is blocked until VPN is restored.")
                .setSmallIcon(R.drawable.ic_shield)
                .setContentIntent(openIntent)
                .setOngoing(true)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .build()
            val nm = getSystemService(android.app.NotificationManager::class.java)
            nm?.notify(NOTIFICATION_ID_KILLSWITCH, notification)
        } catch (e: Exception) { /* ignore */ }
    }

    private fun dismissKillSwitchNotification() {
        try {
            val nm = getSystemService(android.app.NotificationManager::class.java)
            nm?.cancel(NOTIFICATION_ID_KILLSWITCH)
        } catch (e: Exception) { /* ignore */ }
    }

    private fun recordNetworkEvent(buffer: ByteBuffer, length: Int): Boolean {
        if (length < 20 || ((buffer.get(0).toInt() and 0xF0) shr 4) != 4) return false

        val headerLen = (buffer.get(0).toInt() and 0x0F) * 4
        val srcIpBytes = ByteArray(4) { buffer.get(12 + it) }
        val destIpBytes = ByteArray(4) { buffer.get(16 + it) }
        val destIp = destIpBytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
        val protocol = buffer.get(9).toInt() and 0xFF
        val protoStr = if (protocol == 6) "TCP" else if (protocol == 17) "UDP" else "OTHER"
        val hasPorts = (protocol == 6 || protocol == 17) && headerLen >= 20 && length >= headerLen + 4
        val srcPort = if (hasPorts) {
            ((buffer.get(headerLen).toInt() and 0xFF) shl 8) or (buffer.get(headerLen + 1).toInt() and 0xFF)
        } else 0
        val destPort = if (hasPorts) {
            ((buffer.get(headerLen + 2).toInt() and 0xFF) shl 8) or (buffer.get(headerLen + 3).toInt() and 0xFF)
        } else 0

        val blocked = ThreatIntelligence.isBlockedIp(destIp)

        val now = System.currentTimeMillis()
        val key = "$destIp:$destPort:$protoStr"
        val last = lastLogged[key]
        if (last != null && now - last < LOG_THROTTLE_MS) return blocked
        if (lastLogged.size > 2000) lastLogged.clear()
        lastLogged[key] = now

        val flagged = blocked || ThreatIntelligence.isSuspiciousIp(destIp) ||
            ThreatIntelligence.isSuspiciousHour(
                java.util.Calendar.getInstance().get(java.util.Calendar.HOUR_OF_DAY)
            )
        val (appPackage, appName) =
            if (hasPorts) resolveOwner(protocol, srcIpBytes, srcPort, destIpBytes, destPort)
            else UNKNOWN_APP

        ioScope.launch {
            try {
                val app = applicationContext as ShieldOSApplication
                app.database.networkEventDao().insert(
                    NetworkEventEntity(
                        appPackage = appPackage, appName = appName,
                        destIp = destIp, destPort = destPort, protocol = protoStr,
                        flagged = flagged
                    )
                )
            } catch (e: Exception) { /* ignore */ }
        }
        return blocked
    }

    private fun resolveOwner(
        protocol: Int, srcIp: ByteArray, srcPort: Int, destIp: ByteArray, destPort: Int
    ): Pair<String, String> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return UNKNOWN_APP
        return try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return UNKNOWN_APP
            val uid = cm.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(InetAddress.getByAddress(srcIp), srcPort),
                InetSocketAddress(InetAddress.getByAddress(destIp), destPort)
            )
            if (uid < 0) return UNKNOWN_APP
            uidAppCache.getOrPut(uid) {
                val pkg = packageManager.getPackagesForUid(uid)?.firstOrNull()
                    ?: return UNKNOWN_APP
                val label = try {
                    packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
                } catch (e: Exception) {
                    pkg
                }
                pkg to label
            }
        } catch (e: Exception) {
            UNKNOWN_APP
        }
    }

    fun blockPackage(packageName: String) {
        blockedPackages.add(packageName)
    }

    /** RFC-1071 IP header checksum. */
    private fun ipChecksum(pkt: ByteArray, headerLen: Int): Int {
        var sum = 0
        var i = 0
        while (i < headerLen - 1) {
            sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            i += 2
        }
        while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv() and 0xFFFF
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val torEnabled = prefs.getBoolean("tor_routing_enabled", false)
        val torActive = torEnabled
        val quantumActive = prefs.getBoolean("quantum_resistant_enabled", false)
        val dnsLeakActive = prefs.getBoolean("dns_leak_protection", false)
        val daitaActive = prefs.getBoolean("daita_enabled", false)
        val warpConnected = WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTED
        val combinedModeActive = prefs.getBoolean("warp_combined_mode", false) && warpLocalProxy != null
        val features = StringBuilder(when {
            combinedModeActive -> "Combined: Inspection + WARP active"
            warpConnected -> "WARP Active | IP Hidden"
            else -> "Monitoring connections"
        })
        if (torEnabled) {
            val torLabel = when {
                TorManager.isRunning() -> "Tor Connected"
                TorManager.bootstrapPercent > 0 -> "Tor ${TorManager.bootstrapPercent}%"
                else -> "Tor Starting"
            }
            features.insert(0, "$torLabel • ")
        }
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
    }

    override fun onDestroy() {
        stopVpn()
        try { ioScope.cancel() } catch (e: Exception) { /* ignore */ }
        try { dohClient.dispatcher.executorService.shutdown() } catch (e: Exception) { /* ignore */ }
        super.onDestroy()
    }
}
