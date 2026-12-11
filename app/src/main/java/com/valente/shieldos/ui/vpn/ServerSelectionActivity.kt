package com.valente.shieldos.ui.vpn

import android.content.Context
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.switchmaterial.SwitchMaterial
import com.valente.shieldos.R
import com.valente.shieldos.network.WarpManager
import kotlinx.coroutines.launch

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

        switchWarp.setOnCheckedChangeListener { _, isChecked ->
            WarpManager.setEnabled(this, isChecked)
            updateStatusDisplay()
        }

        btnRegisterWarp.setOnClickListener {
            registerWarp()
        }

        btnApplyCustomConfig.setOnClickListener {
            val config = etCustomConfig.text.toString().trim()
            if (config.isBlank()) {
                Toast.makeText(this, "Please paste a WireGuard config first", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            // Store custom config in prefs
            getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
                .edit().putString("custom_wg_config", config).apply()
            Toast.makeText(this, "Custom config saved. Enable WARP to activate.", Toast.LENGTH_LONG).show()
        }

        // Load saved custom config if any
        val saved = getSharedPreferences("warp_prefs", Context.MODE_PRIVATE)
            .getString("custom_wg_config", null)
        if (saved != null) etCustomConfig.setText(saved)
    }

    private fun registerWarp() {
        progressWarp.visibility = View.VISIBLE
        btnRegisterWarp.isEnabled = false
        tvWarpStatus.text = "Status: Connecting to Cloudflare WARP..."

        lifecycleScope.launch {
            val result = WarpManager.registerAndGetConfig(this@ServerSelectionActivity)
            progressWarp.visibility = View.GONE
            btnRegisterWarp.isEnabled = true

            result.onSuccess { config ->
                WarpManager.setEnabled(this@ServerSelectionActivity, true)
                switchWarp.isChecked = true
                val ip = WarpManager.getCurrentExitIp()
                tvWarpStatus.text = "Status: Connected — Exit IP: $ip"
                Toast.makeText(this@ServerSelectionActivity,
                    "WARP registered! WireGuard config ready.", Toast.LENGTH_LONG).show()
            }.onFailure { e ->
                tvWarpStatus.text = "Status: Error — ${e.message}"
                Toast.makeText(this@ServerSelectionActivity,
                    "WARP registration failed: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun updateStatusDisplay() {
        val enabled = WarpManager.isEnabled(this)
        val hasConfig = WarpManager.hasCredentials(this)
        tvWarpStatus.text = when {
            !enabled -> "Status: Disabled"
            hasConfig -> "Status: Connected (config available)"
            else -> "Status: Enabled but not registered — tap Register"
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        onBackPressedDispatcher.onBackPressed(); return true
    }
}
