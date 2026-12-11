package com.valente.shieldos.network

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.torproject.jni.TorService
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Runs the embedded Tor bundled in info.guardianproject:tor-android (libtor.so + TorService).
 * No Orbot needed. TorService opens SOCKS5 on 127.0.0.1:9050 when that port is free,
 * otherwise on an automatically chosen port (see [socksPort]).
 */
object TorManager {
    private const val TAG = "TorManager"
    const val SOCKS_PORT = 9050
    private const val BOOTSTRAP_TIMEOUT_MS = 120_000L
    private const val POLL_INTERVAL_MS = 500L

    @Volatile private var running = false
    @Volatile var bootstrapPercent = 0
        private set
    @Volatile var statusMessage = "Not started"
        private set

    /** Actual SOCKS5 port in use (9050 unless it was already taken). */
    val socksPort: Int
        get() = TorService.socksPort.takeIf { it > 0 } ?: SOCKS_PORT

    var onBootstrapProgress: ((Int, String) -> Unit)? = null
    var onReady: (() -> Unit)? = null
    var onError: ((String) -> Unit)? = null

    // Own scope: bootstrap must survive the Activity that requested it.
    private val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var bootstrapJob: Job? = null
    private var appContext: Context? = null
    @Volatile private var torService: TorService? = null
    private var bound = false

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            torService = (binder as? TorService.LocalBinder)?.service
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            torService = null
            running = false
        }
    }

    fun isRunning() = running

    @Suppress("UNUSED_PARAMETER")
    @Synchronized
    fun start(context: Context, scope: CoroutineScope) {
        if (running) { onReady?.invoke(); return }
        if (bootstrapJob?.isActive == true) return
        val ctx = context.applicationContext
        appContext = ctx
        bootstrapJob = managerScope.launch {
            try {
                bootstrap(ctx)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                Log.e(TAG, "Tor start failed", e)
                fail(e.message ?: "Unknown error")
            }
        }
    }

    @Synchronized
    fun stop() {
        bootstrapJob?.cancel()
        bootstrapJob = null
        shutdownService()
        running = false
        bootstrapPercent = 0
        statusMessage = "Stopped"
    }

    private fun shutdownService() {
        val ctx = appContext ?: return
        if (bound) {
            try { ctx.unbindService(connection) } catch (e: Exception) { /* ignore */ }
            bound = false
        }
        try { ctx.stopService(Intent(ctx, TorService::class.java)) } catch (e: Exception) { /* ignore */ }
        torService = null
    }

    private suspend fun bootstrap(ctx: Context) {
        updateProgress(1, "Starting Tor...")
        val intent = Intent(ctx, TorService::class.java)
        bound = withContext(Dispatchers.Main) {
            ctx.bindService(intent, connection, Context.BIND_AUTO_CREATE)
        }
        if (!bound) {
            fail("Could not start the embedded Tor service")
            return
        }

        val deadline = System.currentTimeMillis() + BOOTSTRAP_TIMEOUT_MS
        while (managerScope.isActive && System.currentTimeMillis() < deadline) {
            val pct = readBootstrapPercent()
            if (pct != null && pct > bootstrapPercent) {
                val msg = when {
                    pct < 50 -> "Tor: Connecting"
                    pct < 100 -> "Tor: Routing"
                    else -> "Tor: Connected"
                }
                updateProgress(pct, msg)
            }
            if (pct != null && pct >= 100 && isSocksUp()) {
                running = true
                Log.i(TAG, "Tor ready, SOCKS5 on 127.0.0.1:$socksPort")
                withContext(Dispatchers.Main) { onReady?.invoke() }
                return
            }
            delay(POLL_INTERVAL_MS)
        }
        fail("Tor failed to bootstrap within 2 minutes")
    }

    /** Parses e.g. `NOTICE BOOTSTRAP PROGRESS=85 TAG=... SUMMARY="..."`; null until the control socket is up. */
    private fun readBootstrapPercent(): Int? {
        val conn = torService?.torControlConnection ?: return null
        return try {
            val info = conn.getInfo("status/bootstrap-phase") ?: return null
            Regex("""PROGRESS=(\d+)""").find(info)?.groupValues?.get(1)?.toIntOrNull()
        } catch (e: Exception) {
            null
        }
    }

    private fun isSocksUp(): Boolean = try {
        Socket().use { it.connect(InetSocketAddress("127.0.0.1", socksPort), 2000) }
        true
    } catch (e: Exception) {
        false
    }

    private suspend fun fail(msg: String) {
        shutdownService()
        running = false
        bootstrapPercent = 0
        statusMessage = msg
        withContext(Dispatchers.Main) { onError?.invoke(msg) }
    }

    private suspend fun updateProgress(pct: Int, msg: String) {
        bootstrapPercent = pct
        statusMessage = msg
        withContext(Dispatchers.Main) { onBootstrapProgress?.invoke(pct, msg) }
    }
}
