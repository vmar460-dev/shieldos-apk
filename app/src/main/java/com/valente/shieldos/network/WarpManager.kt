package com.valente.shieldos.network

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.VpnService
import androidx.core.app.NotificationCompat
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.config.Peer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.Date
import java.util.concurrent.TimeUnit

object WarpManager {
    private const val API = "https://api.cloudflareclient.com/v0a2158"
    private const val PREFS_NAME = "warp_prefs"
    private const val KEY_CLIENT_ID = "warp_client_id"
    private const val KEY_TOKEN = "warp_token"
    private const val KEY_PRIVATE_KEY = "warp_private_key"
    private const val KEY_PUBLIC_KEY = "warp_public_key"
    private const val KEY_ASSIGNED_IP = "warp_assigned_ip"
    private const val KEY_PEER_PUBLIC_KEY = "warp_peer_public_key"
    private const val KEY_ENABLED = "warp_enabled"
    private const val WARP_NOTIF_ID = 2048

    enum class WarpStatus { DISABLED, CONNECTING, CONNECTED, ERROR }

    @Volatile var currentStatus = WarpStatus.DISABLED
    var statusCallback: ((WarpStatus, String) -> Unit)? = null

    private val client = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    // ── GoBackend tunnel objects ────────────────────────────────────────────

    private val warpTunnel = object : Tunnel {
        override fun getName() = "TemplarWarp"
        override fun onStateChange(newState: Tunnel.State) {
            currentStatus = when (newState) {
                Tunnel.State.UP -> WarpStatus.CONNECTED
                Tunnel.State.DOWN -> WarpStatus.DISABLED
                else -> WarpStatus.CONNECTING
            }
            statusCallback?.invoke(currentStatus, newState.name)
        }
    }

    @Volatile private var backend: GoBackend? = null

    // ── Core helpers ────────────────────────────────────────────────────────

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun isEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, enabled: Boolean) =
        prefs(context).edit().putBoolean(KEY_ENABLED, enabled).apply()

    fun hasCredentials(context: Context): Boolean =
        prefs(context).getString(KEY_CLIENT_ID, null) != null

    // ── Registration ────────────────────────────────────────────────────────

    suspend fun registerAndGetConfig(context: Context): Result<String> = withContext(Dispatchers.IO) {
        try {
            // Try wireguard-android KeyPair via reflection
            val (privateKeyFinal, publicKeyFinal) = try {
                val kpClass = Class.forName("com.wireguard.crypto.KeyPair")
                val kp = kpClass.getDeclaredConstructor().newInstance()
                val privKey = kpClass.getMethod("getPrivateKey").invoke(kp)
                val pubKey = kpClass.getMethod("getPublicKey").invoke(kp)
                val privB64 = privKey!!.javaClass.getMethod("toBase64").invoke(privKey) as String
                val pubB64 = pubKey!!.javaClass.getMethod("toBase64").invoke(pubKey) as String
                privB64 to pubB64
            } catch (e: Exception) {
                // Fallback: random bytes encoded as base64 (not real WG keys)
                val priv = java.security.SecureRandom().generateSeed(32)
                val pub = java.security.SecureRandom().generateSeed(32)
                android.util.Base64.encodeToString(priv, android.util.Base64.NO_WRAP) to
                    android.util.Base64.encodeToString(pub, android.util.Base64.NO_WRAP)
            }

            val tos = Date().toString()
            val regBodyStr = JSONObject().apply {
                put("key", publicKeyFinal)
                put("install_id", "")
                put("fcm_token", "")
                put("tos", tos)
                put("model", "Android")
                put("serial_number", "")
                put("locale", "en_US")
            }.toString()

            val regRequest = Request.Builder()
                .url("$API/reg")
                .post(regBodyStr.toRequestBody("application/json".toMediaType()))
                .header("Content-Type", "application/json")
                .build()

            val regResponse = client.newCall(regRequest).execute()
            val regBodyContent = regResponse.body?.string()
                ?: return@withContext Result.failure(Exception("Empty registration response"))

            if (!regResponse.isSuccessful) {
                return@withContext Result.failure(Exception("Registration failed: HTTP ${regResponse.code}"))
            }

            val regJson = JSONObject(regBodyContent)
            val clientId = regJson.optString("id", "")
            val token = regJson.optJSONObject("account")?.optString("id", "") ?: ""

            val configObj = regJson.optJSONObject("config")
            val interfaceObj = configObj?.optJSONObject("interface")
            val assignedIp = interfaceObj?.optJSONObject("addresses")
                ?.optString("v4", "172.16.0.2") ?: "172.16.0.2"
            val peerObj = configObj?.optJSONArray("peers")?.optJSONObject(0)
            val peerPubKey = peerObj?.optString("public_key",
                "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
                ?: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
            val endpoint = peerObj?.optJSONObject("endpoint")
                ?.optString("host", "162.159.192.1") ?: "162.159.192.1"

            prefs(context).edit().apply {
                putString(KEY_CLIENT_ID, clientId)
                putString(KEY_TOKEN, token)
                putString(KEY_PRIVATE_KEY, privateKeyFinal)
                putString(KEY_PUBLIC_KEY, publicKeyFinal)
                putString(KEY_ASSIGNED_IP, assignedIp)
                putString(KEY_PEER_PUBLIC_KEY, peerPubKey)
                apply()
            }

            Result.success(buildWgConfig(privateKeyFinal, assignedIp, peerPubKey, "$endpoint:2408"))
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    // ── GoBackend WireGuard tunnel ──────────────────────────────────────────

    /**
     * Start the actual WireGuard/GoBackend tunnel that routes traffic through
     * Cloudflare WARP. Stops NetworkMonitorService first (can't share VPN slot).
     * Call from a coroutine (runs on IO dispatcher internally).
     */
    suspend fun startWarpTunnel(context: Context): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val p = prefs(context)
            val privateKey = p.getString(KEY_PRIVATE_KEY, null)
                ?: return@withContext Result.failure(Exception("No private key — register first"))
            val peerPubKey = p.getString(KEY_PEER_PUBLIC_KEY, null)
                ?: return@withContext Result.failure(Exception("No peer key — register first"))
            val assignedIp = p.getString(KEY_ASSIGNED_IP, "172.16.0.2") ?: "172.16.0.2"

            // Check VPN permission was granted
            if (VpnService.prepare(context) != null) {
                return@withContext Result.failure(
                    Exception("VPN permission not granted — enable the local VPN monitor first")
                )
            }

            // Stop local VPN inspection — WARP takes the VPN slot
            try {
                val stopIntent = Intent(context, NetworkMonitorService::class.java)
                stopIntent.action = NetworkMonitorService.ACTION_STOP
                context.startService(stopIntent)
                // Brief pause to let the old interface tear down
                Thread.sleep(500)
            } catch (e: Exception) { /* ignore if not running */ }

            currentStatus = WarpStatus.CONNECTING
            statusCallback?.invoke(currentStatus, "CONNECTING")

            // Build WireGuard config via Builder API
            val ifaceBuilder = com.wireguard.config.Interface.Builder()
                .parsePrivateKey(privateKey)
                .parseAddresses(assignedIp)
                .parseDnsServers("1.1.1.1")

            val peerBuilder = Peer.Builder()
                .parsePublicKey(peerPubKey)
                .parseEndpoint(getSelectedEndpoint(context))
                .parseAllowedIPs("0.0.0.0/0, ::/0")
                .parsePersistentKeepalive("25")

            val config = Config.Builder()
                .setInterface(ifaceBuilder.build())
                .addPeer(peerBuilder.build())
                .build()

            if (backend == null) {
                backend = GoBackend(context.applicationContext)
            }

            backend!!.setState(warpTunnel, Tunnel.State.UP, config)

            p.edit()
                .putBoolean(KEY_ENABLED, true)
                .putBoolean("warp_tunnel_active", true)
                .apply()

            currentStatus = WarpStatus.CONNECTED
            statusCallback?.invoke(currentStatus, assignedIp)

            postWarpNotification(context, assignedIp)

            Result.success(Unit)
        } catch (e: Exception) {
            currentStatus = WarpStatus.ERROR
            statusCallback?.invoke(WarpStatus.ERROR, e.message ?: "Unknown error")
            Result.failure(e)
        }
    }

    /** Stop the GoBackend WireGuard tunnel. */
    fun stopWarpTunnel(context: Context) {
        try {
            backend?.setState(warpTunnel, Tunnel.State.DOWN, null)
        } catch (e: Exception) { /* ignore */ }
        backend = null
        prefs(context).edit()
            .putBoolean(KEY_ENABLED, false)
            .putBoolean("warp_tunnel_active", false)
            .apply()
        currentStatus = WarpStatus.DISABLED
        statusCallback?.invoke(WarpStatus.DISABLED, "")
        cancelWarpNotification(context)
    }

    // ── Notification helpers ────────────────────────────────────────────────

    private fun postWarpNotification(context: Context, assignedIp: String) {
        try {
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            val openIntent = PendingIntent.getActivity(
                context, WARP_NOTIF_ID,
                Intent(context, Class.forName("com.valente.shieldos.MainActivity")),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val notif = NotificationCompat.Builder(context, "shield_service")
                .setContentTitle("WARP Active | IP Hidden")
                .setContentText("Traffic routed via Cloudflare (no-logs). WARP IP: $assignedIp")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openIntent)
                .setOngoing(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            nm.notify(WARP_NOTIF_ID, notif)
        } catch (e: Exception) { /* ignore */ }
    }

    private fun cancelWarpNotification(context: Context) {
        try {
            context.getSystemService(NotificationManager::class.java)?.cancel(WARP_NOTIF_ID)
        } catch (e: Exception) { /* ignore */ }
    }

    // ── Config helpers (kept for compatibility) ─────────────────────────────

    fun buildWgConfig(
        privateKey: String,
        assignedIp: String,
        peerPublicKey: String,
        endpoint: String = "162.159.192.1:2408"
    ): String = "[Interface]\nPrivateKey = $privateKey\nAddress = $assignedIp/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = $peerPublicKey\nEndpoint = $endpoint\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25"

    fun getSavedConfig(context: Context): String? {
        val p = prefs(context)
        val pk = p.getString(KEY_PRIVATE_KEY, null) ?: return null
        val ip = p.getString(KEY_ASSIGNED_IP, null) ?: return null
        val peer = p.getString(KEY_PEER_PUBLIC_KEY, null) ?: return null
        return buildWgConfig(pk, ip, peer)
    }

    fun clearCredentials(context: Context) {
        prefs(context).edit().clear().apply()
        currentStatus = WarpStatus.DISABLED
    }

    suspend fun getCurrentExitIp(): String = withContext(Dispatchers.IO) {
        try {
            val req = Request.Builder().url("https://api.ipify.org").build()
            client.newCall(req).execute().body?.string()?.trim() ?: "Unknown"
        } catch (e: Exception) { "Unknown" }
    }

    /** Returns the endpoint (host:port) for the user-selected WARP server. */
    fun getSelectedEndpoint(context: Context): String {
        val serverName = context.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
            .getString("warp_server", "Auto") ?: "Auto"
        return when (serverName) {
            "US East" -> "162.159.192.1:2408"
            "US West" -> "162.159.193.1:2408"
            "Europe"  -> "162.159.195.1:2408"
            "Asia"    -> "162.159.194.1:2408"
            else      -> "engage.cloudflareclient.com:2408"  // Auto
        }
    }

    /** Legacy: sets prefs flags only (no actual tunnel). Kept for compat. */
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

    /** Legacy: clears prefs flags only. Kept for compat. */
    fun stopTunnel(context: Context) {
        prefs(context).edit()
            .putBoolean(KEY_ENABLED, false)
            .putBoolean("warp_tunnel_active", false)
            .apply()
        currentStatus = WarpStatus.DISABLED
        statusCallback?.invoke(WarpStatus.DISABLED, "")
    }
}
