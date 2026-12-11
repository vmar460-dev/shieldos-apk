package com.valente.shieldos.network

import android.net.VpnService
import android.util.Log
import java.io.*
import java.net.*
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * Local transparent proxy for combined WARP + inspection mode (v6.1.0).
 *
 * Listens on a dynamic localhost port. NetworkMonitorService redirects
 * port 80/443 TCP SYN packets here by rewriting the destination IP/port in
 * the TUN packet before writing it back to the VPN interface.
 *
 * This proxy then opens a PROTECTED outbound socket (bypassing VPN loop via
 * VpnService.protect()) and optionally routes through Cloudflare WARP's HTTP
 * proxy endpoint (1.1.1.1:443) for IP hiding.
 *
 * Connection table: app srcPort → (origDstIp, origDstPort).
 * NetworkMonitorService populates this map when it redirects a SYN packet.
 * On accept(), this proxy looks up the client's remote port to find the real dest.
 */
class WarpLocalProxy(private val vpnService: VpnService) {

    companion object {
        private const val TAG = "WarpLocalProxy"
        // Cloudflare WARP free proxy endpoint (HTTP CONNECT tunneling)
        private const val WARP_PROXY_HOST = "1.1.1.1"
        private const val WARP_PROXY_PORT = 443
        private const val BUFFER_SIZE = 8192
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val RELAY_TIMEOUT_MS = 30_000

        /**
         * Shared connection table populated by NetworkMonitorService when it
         * rewrites a SYN packet: srcPort → (origDstIp, origDstPort).
         */
        val connectionTable = ConcurrentHashMap<Int, Pair<String, Int>>()

        @Volatile
        var instance: WarpLocalProxy? = null

        /** Port the proxy is listening on (0 if not running). */
        val proxyPort: Int
            get() = instance?.serverSocket?.localPort ?: 0
    }

    // Bind to any free port on loopback
    private val serverSocket = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
    private val executor = Executors.newCachedThreadPool()

    @Volatile
    private var running = false

    fun start() {
        running = true
        instance = this
        executor.submit {
            Log.i(TAG, "WarpLocalProxy started on port ${serverSocket.localPort}")
            while (running && !serverSocket.isClosed) {
                try {
                    val client = serverSocket.accept()
                    executor.submit { handleClient(client) }
                } catch (e: Exception) {
                    if (running) Log.w(TAG, "Accept error: ${e.message}")
                }
            }
        }
    }

    fun stop() {
        running = false
        if (instance === this) instance = null
        try { serverSocket.close() } catch (e: Exception) { /* ignore */ }
        executor.shutdownNow()
        connectionTable.clear()
        Log.i(TAG, "WarpLocalProxy stopped")
    }

    private fun handleClient(client: Socket) {
        try {
            val clientPort = client.port
            val entry = connectionTable.remove(clientPort)
            if (entry == null) {
                Log.w(TAG, "No connection table entry for port $clientPort — dropping")
                client.close()
                return
            }
            val (origIp, origPort) = entry
            Log.d(TAG, "Proxying [$clientPort] → $origIp:$origPort")

            val warpEnabled = WarpManager.isEnabled(vpnService) && WarpManager.hasCredentials(vpnService)

            if (warpEnabled) {
                connectViaWarp(client, origIp, origPort)
            } else {
                val outSocket = Socket()
                vpnService.protect(outSocket)
                connectDirect(client, origIp, origPort, outSocket)
            }
        } catch (e: Exception) {
            Log.w(TAG, "handleClient error: ${e.message}")
        } finally {
            try { client.close() } catch (e: Exception) { /* ignore */ }
        }
    }

    private fun connectViaWarp(client: Socket, origIp: String, origPort: Int) {
        val outSocket = Socket()
        vpnService.protect(outSocket)  // CRITICAL: prevents routing loop
        try {
            outSocket.connect(InetSocketAddress(WARP_PROXY_HOST, WARP_PROXY_PORT), CONNECT_TIMEOUT_MS)
            outSocket.soTimeout = RELAY_TIMEOUT_MS

            val proxyOut = outSocket.getOutputStream()
            val proxyIn = outSocket.getInputStream()

            // HTTP CONNECT tunnel through Cloudflare WARP proxy
            val connectReq = "CONNECT $origIp:$origPort HTTP/1.1\r\n" +
                "Host: $origIp:$origPort\r\n" +
                "Proxy-Connection: keep-alive\r\n\r\n"
            proxyOut.write(connectReq.toByteArray(Charsets.US_ASCII))
            proxyOut.flush()

            // Read response — expect "HTTP/1.x 200 ..."
            val responseLine = readHttpLine(proxyIn)
            if (responseLine == null || !responseLine.contains("200")) {
                Log.w(TAG, "WARP CONNECT rejected: $responseLine — falling back to direct")
                try { outSocket.close() } catch (e: Exception) { /* ignore */ }
                val fallback = Socket()
                vpnService.protect(fallback)
                connectDirect(client, origIp, origPort, fallback)
                return
            }
            // Drain remaining response headers
            var headerLine = readHttpLine(proxyIn)
            while (headerLine != null && headerLine.isNotEmpty()) {
                headerLine = readHttpLine(proxyIn)
            }

            // Tunnel established — relay bytes bidirectionally
            relay(client, outSocket)
        } catch (e: Exception) {
            Log.w(TAG, "WARP connect failed ($origIp:$origPort): ${e.message}")
            try { outSocket.close() } catch (ex: Exception) { /* ignore */ }
            // Fallback: direct protected socket
            val fallback = Socket()
            vpnService.protect(fallback)
            connectDirect(client, origIp, origPort, fallback)
        }
    }

    private fun connectDirect(client: Socket, ip: String, port: Int, out: Socket) {
        try {
            out.connect(InetSocketAddress(ip, port), CONNECT_TIMEOUT_MS)
            out.soTimeout = RELAY_TIMEOUT_MS
            relay(client, out)
        } catch (e: Exception) {
            Log.w(TAG, "Direct connect failed to $ip:$port: ${e.message}")
        } finally {
            try { out.close() } catch (e: Exception) { /* ignore */ }
        }
    }

    /** Bidirectional relay between two sockets (blocks until both sides close). */
    private fun relay(a: Socket, b: Socket) {
        val t1 = Thread {
            try {
                val buf = ByteArray(BUFFER_SIZE)
                val inp = a.getInputStream()
                val out = b.getOutputStream()
                var n: Int
                while (inp.read(buf).also { n = it } != -1) {
                    out.write(buf, 0, n)
                    out.flush()
                }
            } catch (e: Exception) { /* connection closed */ }
            try { b.shutdownOutput() } catch (e: Exception) { /* ignore */ }
        }
        val t2 = Thread {
            try {
                val buf = ByteArray(BUFFER_SIZE)
                val inp = b.getInputStream()
                val out = a.getOutputStream()
                var n: Int
                while (inp.read(buf).also { n = it } != -1) {
                    out.write(buf, 0, n)
                    out.flush()
                }
            } catch (e: Exception) { /* connection closed */ }
            try { a.shutdownOutput() } catch (e: Exception) { /* ignore */ }
        }
        t1.isDaemon = true
        t2.isDaemon = true
        t1.start()
        t2.start()
        try { t1.join(60_000) } catch (e: InterruptedException) { /* ignore */ }
        try { t2.join(5_000) } catch (e: InterruptedException) { /* ignore */ }
        try { a.close() } catch (e: Exception) { /* ignore */ }
        try { b.close() } catch (e: Exception) { /* ignore */ }
    }

    /** Read one HTTP header line (CR LF terminated) from raw InputStream. */
    private fun readHttpLine(inp: InputStream): String? {
        val sb = StringBuilder()
        var prev = -1
        while (true) {
            val c = try { inp.read() } catch (e: Exception) { return null }
            if (c == -1) return if (sb.isEmpty()) null else sb.toString()
            if (prev == '\r'.code && c == '\n'.code) {
                return sb.dropLast(1).toString()
            }
            sb.append(c.toChar())
            prev = c
        }
    }
}
