package com.valente.shieldos.ui.vpn

import android.content.Context
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.switchmaterial.SwitchMaterial
import com.valente.shieldos.R
import com.valente.shieldos.network.WarpManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetAddress

class ServerSelectionActivity : AppCompatActivity() {

    companion object {
        val WARP_SERVERS = linkedMapOf(
            "Auto"     to "engage.cloudflareclient.com:2408",
            "US East"  to "162.159.192.1:2408",
            "US West"  to "162.159.193.1:2408",
            "Europe"   to "162.159.195.1:2408",
            "Asia"     to "162.159.194.1:2408"
        )
    }

    private lateinit var switchWarp: SwitchMaterial
    private lateinit var tvWarpStatus: TextView
    private lateinit var progressWarp: ProgressBar
    private lateinit var btnRegisterWarp: Button
    private lateinit var etCustomConfig: EditText
    private lateinit var btnApplyCustomConfig: Button
    private lateinit var rgServerSelection: RadioGroup
    private lateinit var btnPingServers: Button

    // Ping TextViews
    private lateinit var tvPingAuto: TextView
    private lateinit var tvPingUsEast: TextView
    private lateinit var tvPingUsWest: TextView
    private lateinit var tvPingEurope: TextView
    private lateinit var tvPingAsia: TextView

    private val prefs by lazy { getSharedPreferences("warp_prefs", Context.MODE_PRIVATE) }
    private val shieldPrefs by lazy { getSharedPreferences("shield_prefs", Context.MODE_PRIVATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_server_selection)

        val toolbar = findViewById<androidx.appcompat.widget.Toolbar>(R.id.toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        switchWarp = findViewById(R.id.switchWarp)
        tvWarpStatus = findViewById(R.id.tvWarpStatus)
        progressWarp = findViewById(R.id.progressWarp)
        btnRegisterWarp = findViewById(R.id.btnRegisterWarp)
        etCustomConfig = findViewById(R.id.etCustomConfig)
        btnApplyCustomConfig = findViewById(R.id.btnApplyCustomConfig)
        rgServerSelection = findViewById(R.id.rgServerSelection)
        btnPingServers = findViewById(R.id.btnPingServers)
        tvPingAuto = findViewById(R.id.tvPingAuto)
        tvPingUsEast = findViewById(R.id.tvPingUsEast)
        tvPingUsWest = findViewById(R.id.tvPingUsWest)
        tvPingEurope = findViewById(R.id.tvPingEurope)
        tvPingAsia = findViewById(R.id.tvPingAsia)

        // Restore saved server selection
        val savedServer = shieldPrefs.getString("warp_server", "Auto") ?: "Auto"
        setServerRadio(savedServer)

        // Load current state
        switchWarp.isChecked = WarpManager.isEnabled(this)
        updateStatusDisplay()

        switchWarp.setOnCheckedChangeListener { _, isChecked ->
            WarpManager.setEnabled(this, isChecked)
            if (!isChecked && WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTED) {
                disconnectWarp()
            }
            updateStatusDisplay()
        }

        rgServerSelection.setOnCheckedChangeListener { _, checkedId ->
            val serverName = when (checkedId) {
                R.id.rbServerAuto -> "Auto"
                R.id.rbServerUsEast -> "US East"
                R.id.rbServerUsWest -> "US West"
                R.id.rbServerEurope -> "Europe"
                R.id.rbServerAsia -> "Asia"
                else -> "Auto"
            }
            shieldPrefs.edit().putString("warp_server", serverName).apply()
        }

        btnPingServers.setOnClickListener { pingAllServers() }

        btnRegisterWarp.setOnClickListener {
            if (WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTED) {
                disconnectWarp()
            } else {
                AlertDialog.Builder(this)
                    .setTitle("Enable Cloudflare WARP?")
                    .setMessage(
                        "⚠️ Enabling WARP will pause local network inspection while active.\n\n" +
                        "Your traffic will be routed through Cloudflare's servers " +
                        "(cloudflare.com/application/privacypolicy/).\n\n" +
                        "Tap Connect to proceed."
                    )
                    .setPositiveButton("Connect") { _, _ -> connectWarp() }
                    .setNegativeButton("Cancel", null)
                    .show()
            }
        }

        btnApplyCustomConfig.setOnClickListener {
            val config = etCustomConfig.text.toString().trim()
            if (config.isBlank()) {
                Toast.makeText(this, "Please paste a WireGuard config first", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            prefs.edit().putString("custom_wg_config", config).apply()
            Toast.makeText(this, "Custom config saved. Enable WARP to activate.", Toast.LENGTH_LONG).show()
        }

        val saved = prefs.getString("custom_wg_config", null)
        if (saved != null) etCustomConfig.setText(saved)

        // Auto-ping on open (background)
        pingAllServers()
    }

    private fun setServerRadio(serverName: String) {
        val id = when (serverName) {
            "Auto"    -> R.id.rbServerAuto
            "US East" -> R.id.rbServerUsEast
            "US West" -> R.id.rbServerUsWest
            "Europe"  -> R.id.rbServerEurope
            "Asia"    -> R.id.rbServerAsia
            else      -> R.id.rbServerAuto
        }
        rgServerSelection.check(id)
    }

    private fun pingAllServers() {
        btnPingServers.isEnabled = false
        val servers = listOf(
            "engage.cloudflareclient.com" to tvPingAuto,
            "162.159.192.1" to tvPingUsEast,
            "162.159.193.1" to tvPingUsWest,
            "162.159.195.1" to tvPingEurope,
            "162.159.194.1" to tvPingAsia
        )
        servers.forEach { (_, tv) -> tv.text = "⏳" }
        lifecycleScope.launch {
            servers.forEach { (host, tv) ->
                val ms = withContext(Dispatchers.IO) { pingHost(host) }
                val label = if (ms < 0) "✗ unreachable" else "${ms}ms"
                val color = when {
                    ms < 0 -> Color.RED
                    ms < 100 -> Color.parseColor("#4CAF50")
                    ms < 300 -> Color.parseColor("#FF9800")
                    else -> Color.RED
                }
                tv.text = label
                tv.setTextColor(color)
            }
            btnPingServers.isEnabled = true
        }
    }

    private fun pingHost(host: String): Long {
        return try {
            val start = System.currentTimeMillis()
            InetAddress.getByName(host)
            System.currentTimeMillis() - start
        } catch (e: Exception) {
            -1L
        }
    }

    private fun connectWarp() {
        val vpnIntent = VpnService.prepare(this)
        if (vpnIntent != null) {
            Toast.makeText(
                this,
                "Grant VPN permission first: enable the ShieldOS VPN monitor in the main screen, then come back to connect WARP.",
                Toast.LENGTH_LONG
            ).show()
            return
        }

        setUiBusy(true)
        tvWarpStatus.text = "⏳ Registering with Cloudflare WARP..."

        lifecycleScope.launch {
            val regResult = WarpManager.registerAndGetConfig(this@ServerSelectionActivity)
            if (regResult.isFailure) {
                setUiBusy(false)
                val msg = regResult.exceptionOrNull()?.message ?: "Unknown error"
                tvWarpStatus.text = "❌ Registration failed"
                showError("Registration failed — check internet connection\n\n$msg")
                return@launch
            }

            tvWarpStatus.text = "⏳ Starting WireGuard tunnel..."
            val tunnelResult = WarpManager.startWarpTunnel(this@ServerSelectionActivity)
            if (tunnelResult.isFailure) {
                setUiBusy(false)
                val msg = tunnelResult.exceptionOrNull()?.message ?: "Unknown error"
                tvWarpStatus.text = "❌ Tunnel failed"
                showError(
                    if (msg.contains("not supported", ignoreCase = true) ||
                        msg.contains("GoBackend", ignoreCase = true)) {
                        "WireGuard not supported on this device\n\n$msg"
                    } else {
                        "Tunnel error: $msg"
                    }
                )
                return@launch
            }

            tvWarpStatus.text = "⏳ Verifying connection..."
            val exitIp = WarpManager.getCurrentExitIp()

            prefs.edit().putString("warp_exit_ip", exitIp).apply()

            switchWarp.isChecked = true
            setUiBusy(false)
            updateStatusDisplay()

            Toast.makeText(
                this@ServerSelectionActivity,
                "✅ Connected! Your IP: $exitIp\nYou are now protected by Cloudflare WARP",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private fun disconnectWarp() {
        WarpManager.stopWarpTunnel(this)
        switchWarp.isChecked = false
        prefs.edit().remove("warp_exit_ip").apply()
        updateStatusDisplay()
        Toast.makeText(this, "WARP disconnected. Local inspection may be resumed.", Toast.LENGTH_SHORT).show()
    }

    private fun setUiBusy(busy: Boolean) {
        progressWarp.visibility = if (busy) View.VISIBLE else View.GONE
        btnRegisterWarp.isEnabled = !busy
        switchWarp.isEnabled = !busy
        btnPingServers.isEnabled = !busy
    }

    private fun showError(msg: String) {
        AlertDialog.Builder(this)
            .setTitle("Connection Error")
            .setMessage(msg)
            .setPositiveButton("OK", null)
            .show()
    }

    private fun updateStatusDisplay() {
        val connected = WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTED
        val tunnelActive = prefs.getBoolean("warp_tunnel_active", false)
        val exitIp = prefs.getString("warp_exit_ip", null)
        val serverName = shieldPrefs.getString("warp_server", "Auto") ?: "Auto"

        when {
            connected || tunnelActive -> {
                tvWarpStatus.setTextColor(Color.parseColor("#2E7D32"))
                tvWarpStatus.text = if (exitIp != null)
                    "🟢 Protected by Cloudflare WARP ($serverName)\nExit IP: $exitIp"
                else
                    "🟢 Protected by Cloudflare WARP ($serverName)"
                btnRegisterWarp.text = "Disconnect WARP"
            }
            WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTING -> {
                tvWarpStatus.setTextColor(Color.parseColor("#F57F17"))
                tvWarpStatus.text = "🟡 Connecting to Cloudflare..."
                btnRegisterWarp.text = "Connecting..."
            }
            else -> {
                tvWarpStatus.setTextColor(Color.GRAY)
                tvWarpStatus.text = "⚫ Disconnected — Tap Connect to hide your IP"
                btnRegisterWarp.text = "Register & Connect WARP"
            }
        }
    }

    override fun onResume() {
        super.onResume()
        updateStatusDisplay()
    }

    override fun onSupportNavigateUp(): Boolean {
        onBackPressedDispatcher.onBackPressed(); return true
    }
}
