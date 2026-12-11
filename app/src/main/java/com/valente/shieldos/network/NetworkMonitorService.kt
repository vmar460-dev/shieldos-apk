package com.valente.shieldos.network

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.db.NetworkEventEntity
import com.valente.shieldos.detection.ThreatIntelligence
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.net.InetSocketAddress
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local VPN service that intercepts traffic to monitor connections.
 * Uses a tun interface; no traffic is forwarded to an external server —
 * all processing is local.
 *
 * Android 12+ requires declaring the foreground service type.
 */
class NetworkMonitorService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val isRunning = AtomicBoolean(false)
    private var monitorThread: Thread? = null
    private val blockedPackages = mutableSetOf<String>()

    // v2.0 connection log (only touched from the monitor thread, except ioScope)
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lastLogged = HashMap<String, Long>()
    private val uidAppCache = HashMap<Int, Pair<String, String>>()

    companion object {
        const val ACTION_START = "com.valente.shieldos.START_VPN"
        const val ACTION_STOP = "com.valente.shieldos.STOP_VPN"
        private const val NOTIFICATION_ID = 1002
        private const val LOG_THROTTLE_MS = 60_000L
        private const val EVENT_RETENTION_MS = 7L * 24 * 60 * 60 * 1000
        private val UNKNOWN_APP = "unknown" to "Unknown App"
    }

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

    private fun startVpn() {
        if (isRunning.get()) return

        // Build the VPN interface
        val builder = Builder()
            .setSession("ShieldOS Monitor")
            .addAddress("10.0.0.2", 32)
            .addDnsServer("8.8.8.8")
            .addRoute("0.0.0.0", 0)
            .setMtu(1500)

        // Exclude blocked packages from VPN on API 21+
        for (pkg in blockedPackages) {
            try { builder.addDisallowedApplication(pkg) } catch (e: Exception) { /* ignore */ }
        }

        // Always exclude ourselves
        try { builder.addDisallowedApplication(packageName) } catch (e: Exception) { /* ignore */ }

        vpnInterface = builder.establish() ?: return
        isRunning.set(true)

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

        monitorThread = Thread {
            runMonitorLoop()
        }.also { it.start() }
    }

    private fun stopVpn() {
        isRunning.set(false)
        monitorThread?.interrupt()
        vpnInterface?.close()
        vpnInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun runMonitorLoop() {
        val pfd = vpnInterface ?: return
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteBuffer.allocate(32767)

        while (isRunning.get() && !Thread.currentThread().isInterrupted) {
            try {
                buffer.clear()
                val length = inputStream.read(buffer.array())
                if (length <= 0) continue
                buffer.limit(length)

                // Inspect packet header (IPv4: byte 0 upper nibble = 4)
                val version = (buffer.get(0).toInt() shr 4) and 0xF
                if (version == 4) {
                    val protocol = buffer.get(9).toInt() and 0xFF
                    // TCP=6, UDP=17
                    if (protocol == 6 || protocol == 17) {
                        // Extract dest IP (bytes 16-19)
                        val destIp = "%d.%d.%d.%d".format(
                            buffer.get(16).toInt() and 0xFF,
                            buffer.get(17).toInt() and 0xFF,
                            buffer.get(18).toInt() and 0xFF,
                            buffer.get(19).toInt() and 0xFF
                        )
                        VpnMonitor.recordConnection(destIp, protocol)
                    }
                }

                // Log the connection (best-effort); packets to user-blocked IPs are dropped
                val blocked = try {
                    recordNetworkEvent(buffer, length)
                } catch (e: Exception) {
                    false
                }
                if (blocked) continue

                // Forward packet unchanged (monitor-only mode)
                outputStream.write(buffer.array(), 0, length)
            } catch (e: InterruptedException) {
                break
            } catch (e: Exception) {
                if (!isRunning.get()) break
            }
        }
    }

    /**
     * Best-effort IPv4 parsing. Stores one network_events row per destination
     * (ip:port:protocol) per minute. Returns true if the destination is user-blocked.
     */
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

        // Throttle: a busy connection would otherwise write thousands of rows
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

    /** Maps a connection to the app that owns it (Android 10+); "unknown" otherwise. */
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

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, ShieldOSApplication.CHANNEL_SERVICE)
            .setContentTitle("Network Monitor Active")
            .setContentText("Monitoring app connections")
            .setSmallIcon(R.drawable.ic_network)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    override fun onDestroy() {
        stopVpn()
        try { ioScope.cancel() } catch (e: Exception) { /* ignore */ }
        super.onDestroy()
    }
}
