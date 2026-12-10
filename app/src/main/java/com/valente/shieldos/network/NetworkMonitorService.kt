package com.valente.shieldos.network

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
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

    companion object {
        const val ACTION_START = "com.valente.shieldos.START_VPN"
        const val ACTION_STOP = "com.valente.shieldos.STOP_VPN"
        private const val NOTIFICATION_ID = 1002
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

                // Forward packet unchanged (monitor-only mode)
                outputStream.write(buffer.array(), 0, length)
            } catch (e: InterruptedException) {
                break
            } catch (e: Exception) {
                if (!isRunning.get()) break
            }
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
        super.onDestroy()
    }
}
