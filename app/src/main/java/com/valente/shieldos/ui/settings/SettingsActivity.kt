package com.valente.shieldos.ui.settings

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.content.ContextCompat
import androidx.core.widget.doAfterTextChanged
import com.valente.shieldos.ShieldDeviceAdminReceiver
import com.valente.shieldos.core.AppMode
import com.valente.shieldos.core.ModeManager
import com.valente.shieldos.databinding.ActivitySettingsBinding
import com.valente.shieldos.network.NetworkMonitorService
import com.valente.shieldos.service.LocalAIBotService
import com.valente.shieldos.service.ScanWorker
import com.valente.shieldos.ui.signatures.SignatureImportActivity

class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding
    private lateinit var modeManager: ModeManager
    private var isLoadingSettings = false  // prevents listener loop during loadCurrentSettings()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        // GrapheneOS may return RESULT_CANCELED even when permission is granted.
        // Re-check with VpnService.prepare() — null means permission was granted.
        val stillNeedsPermission = VpnService.prepare(this)
        if (stillNeedsPermission == null) {
            // Permission granted — start VPN
            startVpnService()
        } else {
            // Still denied
            binding.switchVpnMonitor.isChecked = false
            modeManager.setVpnMonitorEnabled(false)
            androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Permission Needed")
                .setMessage("VPN permission was not granted.\n\nTo use Network Monitor:\n1. Tap the Network Monitor switch\n2. Tap Continue\n3. On the next screen tap OK\n\nIf it still fails, check:\nSettings → Apps → Templar Shield → Permissions → and make sure Network is allowed.")
                .setPositiveButton("Try Again") { _, _ ->
                    binding.switchVpnMonitor.isChecked = true
                }
                .setNegativeButton("Not Now", null)
                .show()
        }
    }

    private val prefs by lazy { getSharedPreferences("shield_prefs", Context.MODE_PRIVATE) }

    private val smsPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (!granted) {
            Toast.makeText(this, "Without SMS permission the panic contact can't be texted", Toast.LENGTH_LONG).show()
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
        setupV2Listeners()
    }

    private fun loadCurrentSettings() {
        isLoadingSettings = true
        val mode = modeManager.getCurrentMode()
        binding.tvCurrentMode.text = "Mode: ${mode.displayName}"
        binding.switchGrapheneMode.isChecked = mode == AppMode.GRAPHENE_OS
        binding.switchRemoteUpdates.isChecked = modeManager.isRemoteUpdatesEnabled()
        binding.switchRemoteUpdates.isEnabled = mode == AppMode.STANDARD
        binding.switchVpnMonitor.isChecked = modeManager.isVpnMonitorEnabled()

        val interval = modeManager.getScanIntervalHours()
        binding.etScanInterval.setText(interval.toString())

        binding.switchAiBot.isChecked = prefs.getBoolean("ai_bot_enabled", true)
        binding.etPanicContact.setText(prefs.getString("panic_contact", ""))
        isLoadingSettings = false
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
            if (isLoadingSettings) return@setOnCheckedChangeListener
            if (isChecked) {
                // Check if another VPN (e.g. Mullvad) is already active
                val cm = getSystemService(android.net.ConnectivityManager::class.java)
                val activeNetwork = cm?.activeNetwork
                val hasVpn = cm?.getNetworkCapabilities(activeNetwork)
                    ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true

                if (hasVpn) {
                    binding.switchVpnMonitor.isChecked = false
                    androidx.appcompat.app.AlertDialog.Builder(this)
                        .setTitle("Another VPN is Active")
                        .setMessage("A VPN (like Mullvad) is already running on your phone.\n\nAndroid only allows one VPN at a time, so Templar Shield's Network Monitor cannot activate alongside it.\n\nOptions:\n• Disable Mullvad temporarily → then enable Network Monitor here\n• Or leave Mullvad ON — Templar Shield will still scan apps, clipboard, camera/mic and threats without the network tap")
                        .setPositiveButton("OK", null)
                        .show()
                    return@setOnCheckedChangeListener
                }

                // No other VPN — explain what's about to happen before the system dialog
                androidx.appcompat.app.AlertDialog.Builder(this)
                    .setTitle("Network Monitor")
                    .setMessage("Android will now ask permission to create a VPN connection.\n\nThis VPN stays ONLY on your phone — no data goes to any server. It lets Templar Shield see what your apps are doing on the network.\n\nTap OK on the next screen to allow it.")
                    .setPositiveButton("Continue") { _, _ ->
                        val intent = VpnService.prepare(this)
                        if (intent != null) {
                            vpnPermissionLauncher.launch(intent)
                        } else {
                            startVpnService()
                        }
                    }
                    .setNegativeButton("Cancel") { _, _ ->
                        binding.switchVpnMonitor.isChecked = false
                    }
                    .show()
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

    private fun setupV2Listeners() {
        binding.switchAiBot.setOnCheckedChangeListener { _, isChecked ->
            prefs.edit().putBoolean("ai_bot_enabled", isChecked).apply()
            try {
                if (isChecked) LocalAIBotService.start(this) else LocalAIBotService.stop(this)
            } catch (e: Exception) {
                Toast.makeText(this, "Could not change AI bot state", Toast.LENGTH_SHORT).show()
            }
        }

        binding.etPanicContact.doAfterTextChanged { text ->
            prefs.edit().putString("panic_contact", text?.toString()?.trim().orEmpty()).apply()
        }
        // Once a contact has been entered, ask for the SMS permission panic mode needs
        binding.etPanicContact.setOnFocusChangeListener { _, hasFocus ->
            if (!hasFocus) requestSmsPermissionIfNeeded()
        }
        binding.etPanicContact.setOnEditorActionListener { v, _, _ ->
            v.clearFocus()
            false
        }

        binding.btnDeviceAdmin.setOnClickListener {
            try {
                val admin = ComponentName(this, ShieldDeviceAdminReceiver::class.java)
                val dpm = getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
                if (dpm.isAdminActive(admin)) {
                    Toast.makeText(this, "Device admin is already enabled", Toast.LENGTH_SHORT).show()
                } else {
                    startActivity(
                        Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
                            .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, admin)
                            .putExtra(
                                DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                                "Lets Templar Shield lock the screen when panic mode is activated."
                            )
                    )
                }
            } catch (e: Exception) {
                Toast.makeText(this, "Device admin is not available on this device", Toast.LENGTH_SHORT).show()
            }
        }

        binding.btnImportSignatures.setOnClickListener {
            try {
                startActivity(Intent(this, SignatureImportActivity::class.java))
            } catch (e: Exception) { /* ignore */ }
        }
        // Export lives on the same screen as import
        binding.btnExportSignatures.setOnClickListener {
            try {
                startActivity(Intent(this, SignatureImportActivity::class.java))
            } catch (e: Exception) { /* ignore */ }
        }
    }

    private fun requestSmsPermissionIfNeeded() {
        try {
            val contact = binding.etPanicContact.text?.toString()?.trim().orEmpty()
            if (contact.isNotEmpty() &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.SEND_SMS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                smsPermissionLauncher.launch(Manifest.permission.SEND_SMS)
            }
        } catch (e: Exception) { /* ignore */ }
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
