package com.valente.shieldos.ui.settings

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import com.valente.shieldos.core.AppMode
import com.valente.shieldos.core.ModeManager
import com.valente.shieldos.databinding.ActivitySettingsBinding
import com.valente.shieldos.network.NetworkMonitorService
import com.valente.shieldos.service.ScanWorker

class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding
    private lateinit var modeManager: ModeManager

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        } else {
            binding.switchVpnMonitor.isChecked = false
            Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        modeManager = ModeManager(this)
        loadCurrentSettings()
        setupListeners()
    }

    private fun loadCurrentSettings() {
        val mode = modeManager.getCurrentMode()
        binding.tvCurrentMode.text = "Mode: ${mode.displayName}"
        binding.switchGrapheneMode.isChecked = mode == AppMode.GRAPHENE_OS
        binding.switchRemoteUpdates.isChecked = modeManager.isRemoteUpdatesEnabled()
        binding.switchRemoteUpdates.isEnabled = mode == AppMode.STANDARD
        binding.switchVpnMonitor.isChecked = modeManager.isVpnMonitorEnabled()

        val interval = modeManager.getScanIntervalHours()
        binding.etScanInterval.setText(interval.toString())
    }

    private fun setupListeners() {
        binding.switchGrapheneMode.setOnCheckedChangeListener { _, isChecked ->
            val newMode = if (isChecked) AppMode.GRAPHENE_OS else AppMode.STANDARD
            modeManager.setMode(newMode)
            binding.tvCurrentMode.text = "Mode: ${newMode.displayName}"
            binding.switchRemoteUpdates.isEnabled = newMode == AppMode.STANDARD
            if (isChecked) {
                binding.switchRemoteUpdates.isChecked = false
                modeManager.setRemoteUpdatesEnabled(false)
                Toast.makeText(this, "GrapheneOS Mode: remote updates disabled", Toast.LENGTH_SHORT).show()
            }
        }

        binding.switchRemoteUpdates.setOnCheckedChangeListener { _, isChecked ->
            if (modeManager.isGrapheneOSMode()) {
                binding.switchRemoteUpdates.isChecked = false
                Toast.makeText(this, "Remote updates unavailable in GrapheneOS Mode", Toast.LENGTH_SHORT).show()
                return@setOnCheckedChangeListener
            }
            modeManager.setRemoteUpdatesEnabled(isChecked)
        }

        binding.switchVpnMonitor.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked) {
                val intent = VpnService.prepare(this)
                if (intent != null) {
                    vpnPermissionLauncher.launch(intent)
                } else {
                    startVpnService()
                }
            } else {
                stopService(Intent(this, NetworkMonitorService::class.java))
                modeManager.setVpnMonitorEnabled(false)
            }
        }

        binding.btnSaveScanInterval.setOnClickListener {
            val hours = binding.etScanInterval.text.toString().toIntOrNull() ?: 1
            modeManager.setScanIntervalHours(hours)
            ScanWorker.schedule(this)
            Toast.makeText(this, "Scan interval set to $hours hour(s)", Toast.LENGTH_SHORT).show()
        }
    }

    private fun startVpnService() {
        modeManager.setVpnMonitorEnabled(true)
        val intent = Intent(this, NetworkMonitorService::class.java).apply {
            action = NetworkMonitorService.ACTION_START
        }
        startService(intent)
        Toast.makeText(this, "Network monitor started", Toast.LENGTH_SHORT).show()
    }

    override fun onSupportNavigateUp(): Boolean {
        onBackPressedDispatcher.onBackPressed()
        return true
    }
}
