package com.valente.shieldos.ui.vpn

import android.content.Context
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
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

class ServerSelectionActivity : AppCompatActivity() {

    private lateinit var switchWarp: SwitchMaterial
    private lateinit var tvWarpStatus: TextView
    private lateinit var progressWarp: ProgressBar
    private lateinit var btnRegisterWarp: Button
    private lateinit var etCustomConfig: EditText
    private lateinit var btnApplyCustomConfig: Button

    private val prefs by lazy { getSharedPreferences("warp_prefs", Context.MODE_PRIVATE) }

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

        // Load current state
        switchWarp.isChecked = WarpManager.isEnabled(this)
        updateStatusDisplay()

        // Switch only sets the pref flag; actual tunnel is started/stopped via the button
        switchWarp.setOnCheckedChangeListener { _, isChecked ->
            WarpManager.setEnabled(this, isChecked)
            if (!isChecked && WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTED) {
                disconnectWarp()
            }
            updateStatusDisplay()
        }

        // Connect / Disconnect button
        btnRegisterWarp.setOnClickListener {
            if (WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTED) {
                disconnectWarp()
            } else {
                // Warn about local VPN pause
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
            getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
                .edit().putString("custom_wg_config", config).apply()
            Toast.makeText(this, "Custom config saved. Enable WARP to activate.", Toast.LENGTH_LONG).show()
        }

        // Load saved custom config if any
        val saved = getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
            .getString("custom_wg_config", null)
        if (saved != null) etCustomConfig.setText(saved)
    }

    private fun connectWarp() {
        // Check VPN permission first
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
            // Step 1: Register
            val regResult = WarpManager.registerAndGetConfig(this@ServerSelectionActivity)
            if (regResult.isFailure) {
                setUiBusy(false)
                val msg = regResult.exceptionOrNull()?.message ?: "Unknown error"
                tvWarpStatus.text = "❌ Registration failed"
                showError("Registration failed — check internet connection\n\n$msg")
                return@launch
            }

            // Step 2: Start WireGuard tunnel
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

            // Step 3: Verify connection — fetch exit IP
            tvWarpStatus.text = "⏳ Verifying connection..."
            val exitIp = WarpManager.getCurrentExitIp()

            // Store exit IP for display
            getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
                .edit().putString("warp_exit_ip", exitIp).apply()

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
        getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
            .edit().remove("warp_exit_ip").apply()
        updateStatusDisplay()
        Toast.makeText(this, "WARP disconnected. Local inspection may be resumed.", Toast.LENGTH_SHORT).show()
    }

    private fun setUiBusy(busy: Boolean) {
        progressWarp.visibility = if (busy) View.VISIBLE else View.GONE
        btnRegisterWarp.isEnabled = !busy
        switchWarp.isEnabled = !busy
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

        when {
            connected || tunnelActive -> {
                // CONNECTED — green
                tvWarpStatus.setTextColor(Color.parseColor("#2E7D32"))
                tvWarpStatus.text = if (exitIp != null)
                    "🟢 Protected by Cloudflare WARP\nExit IP: $exitIp"
                else
                    "🟢 Protected by Cloudflare WARP\nTraffic routed via Cloudflare (no-logs policy)"
                btnRegisterWarp.text = "Disconnect WARP"
            }
            WarpManager.currentStatus == WarpManager.WarpStatus.CONNECTING -> {
                // CONNECTING — yellow
                tvWarpStatus.setTextColor(Color.parseColor("#F57F17"))
                tvWarpStatus.text = "🟡 Connecting to Cloudflare..."
                btnRegisterWarp.text = "Connecting..."
            }
            else -> {
                // DISCONNECTED — gray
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
