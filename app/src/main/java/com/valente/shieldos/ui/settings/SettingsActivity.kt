package com.valente.shieldos.ui.settings

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.content.ContextCompat
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import com.valente.shieldos.ShieldDeviceAdminReceiver
import com.valente.shieldos.core.AppMode
import com.valente.shieldos.core.ModeManager
import com.valente.shieldos.databinding.ActivitySettingsBinding
import com.valente.shieldos.network.NetworkMonitorService
import com.valente.shieldos.network.QuantumCrypto
import com.valente.shieldos.network.ShadowsocksClient
import com.valente.shieldos.network.FullScanWorker
import com.valente.shieldos.network.StealthWrapper
import com.valente.shieldos.network.TorManager
import com.valente.shieldos.network.WarpManager
import com.valente.shieldos.network.WebRtcBlocker
import com.valente.shieldos.service.LocalAIBotService
import com.valente.shieldos.service.ScanWorker
import com.valente.shieldos.ui.backup.BackupActivity
import com.valente.shieldos.ui.signatures.SignatureImportActivity
import com.valente.shieldos.ui.vpn.VpnBypassActivity

class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding
    private lateinit var modeManager: ModeManager
    private var isLoadingSettings = false  // prevents listener loop during loadCurrentSettings()

    private val DNS_OPTIONS = listOf(
        "Cloudflare (1.1.1.1)",
        "Quad9 (9.9.9.9)",
        "NextDNS",
        "Custom"
    )
    private val DNS_KEYS = listOf("cloudflare", "quad9", "nextdns", "custom")

    private val THEME_OPTIONS = listOf("Dark (default)", "Light", "System default")
    private val THEME_KEYS = listOf("dark", "light", "system")

    private val LOG_RETENTION_OPTIONS = listOf("1 day", "7 days (default)", "30 days", "Forever")
    private val LOG_RETENTION_DAYS = listOf(1, 7, 30, -1)

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        // GrapheneOS may return RESULT_CANCELED even when permission is granted.
        // Re-check with VpnService.prepare() — null means permission was granted.
        val stillNeedsPermission = VpnService.prepare(this)
        if (stillNeedsPermission == null) {
            startVpnService()
        } else {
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

    // v6.0.0 features read their toggles from the default SharedPreferences
    private val defaultPrefs by lazy { androidx.preference.PreferenceManager.getDefaultSharedPreferences(this) }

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
        setupDnsSpinner()
        setupThemeSpinner()
        setupLogRetentionSpinner()
        loadCurrentSettings()
        setupListeners()
        setupV2Listeners()
        setupV3Listeners()
        setupV4Listeners()
        setupV5Listeners()
        setupV6Listeners()
        setupV61Listeners()
    }

    private fun setupDnsSpinner() {
        val adapter = ArrayAdapter(this, android.R.layout.simple_dropdown_item_1line, DNS_OPTIONS)
        binding.spinnerDnsProvider.setAdapter(adapter)
    }

    private fun setupThemeSpinner() {
        val adapter = ArrayAdapter(this, android.R.layout.simple_dropdown_item_1line, THEME_OPTIONS)
        binding.spinnerTheme.setAdapter(adapter)
    }

    private fun setupLogRetentionSpinner() {
        val adapter = ArrayAdapter(this, android.R.layout.simple_dropdown_item_1line, LOG_RETENTION_OPTIONS)
        binding.spinnerLogRetention.setAdapter(adapter)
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

        // v2.3.0 new settings
        binding.switchKillSwitch.isChecked = prefs.getBoolean("kill_switch_enabled", false)
        binding.switchAdBlock.isChecked = prefs.getBoolean("ad_block_enabled", true)

        val dnsKey = prefs.getString("dns_provider", "system") ?: "system"   // default: system DNS, no interception
        val dnsIdx = DNS_KEYS.indexOf(dnsKey).takeIf { it >= 0 } ?: 0
        binding.spinnerDnsProvider.setText(DNS_OPTIONS[dnsIdx], false)
        binding.layoutCustomDns.visibility = if (dnsKey == "custom") View.VISIBLE else View.GONE
        binding.etCustomDnsUrl.setText(prefs.getString("dns_custom_url", ""))

        // v3.0.0 new settings
        binding.switchLanSharing.isChecked = prefs.getBoolean("lan_sharing_enabled", false)
        binding.switchIpv6Tunnel.isChecked = prefs.getBoolean("ipv6_tunnel_enabled", false)
        binding.switchDaita.isChecked = prefs.getBoolean("daita_enabled", false)
        binding.switchTorRouting.isChecked = prefs.getBoolean("tor_routing_enabled", false)
        binding.switchAntiCensorship.isChecked = prefs.getBoolean("anti_censorship_enabled", false)
        binding.switchQuantumResistant.isChecked = prefs.getBoolean("quantum_resistant_enabled", false)
        binding.switchAutoConnect.isChecked = prefs.getBoolean("auto_connect_enabled", false)
        // DNS Leak Protection: OFF by default — turning this ON will break apps.
        // Only turn ON if you specifically want all DNS encrypted (advanced users).
        binding.switchDnsLeakProtection.isChecked = prefs.getBoolean("dns_leak_protection", false)
        binding.etMtu.setText(prefs.getInt("vpn_mtu", 1280).toString())

        // v4.0.0 new settings
        binding.switchBatterySaver.isChecked = prefs.getBoolean("battery_saver_mode", false)
        binding.switchWebrtcProtection.isChecked = WebRtcBlocker.isEnabled(this)
        binding.switchFullScanSchedule.isChecked = prefs.getBoolean("full_scan_enabled", false)

        // v5.0.0 new settings
        val themeKey = prefs.getString("app_theme", "dark") ?: "dark"
        val themeIdx = THEME_KEYS.indexOf(themeKey).takeIf { it >= 0 } ?: 0
        binding.spinnerTheme.setText(THEME_OPTIONS[themeIdx], false)

        val retentionDays = prefs.getInt("log_retention_days", 7)
        val retentionIdx = LOG_RETENTION_DAYS.indexOf(retentionDays).takeIf { it >= 0 } ?: 1
        binding.spinnerLogRetention.setText(LOG_RETENTION_OPTIONS[retentionIdx], false)
        binding.tvLogRetentionInfo.text = when (retentionDays) {
            -1 -> "Logs kept forever (no automatic deletion)"
            1 -> "Logs auto-deleted after 1 day"
            else -> "Logs auto-deleted after $retentionDays days"
        }
        binding.switchAutoExport.isChecked = prefs.getBoolean("auto_export_enabled", false)
        StealthWrapper.isEnabled = prefs.getBoolean("anti_censorship_enabled", false)

        // v6.0.0 new settings
        binding.switchPhishingScanner.isChecked = defaultPrefs.getBoolean("phishing_scanner_enabled", true)
        binding.switchClipboardAutoClear.isChecked = defaultPrefs.getBoolean("clipboard_auto_clear", true)
        binding.switchWifiGuard.isChecked = defaultPrefs.getBoolean("wifi_guard_enabled", true)
        binding.switchOverlayProtection.isChecked = defaultPrefs.getBoolean("overlay_protection_enabled", true)
        binding.switchExfiltrationDetection.isChecked = defaultPrefs.getBoolean("exfiltration_detection_enabled", true)

        // v6.1.0 combined mode
        binding.switchWarpCombinedMode.isChecked = prefs.getBoolean("warp_combined_mode", false)

        isLoadingSettings = false

        // Update Device Admin button label based on current state
        try {
            val admin = ComponentName(this, ShieldDeviceAdminReceiver::class.java)
            val dpm = getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            binding.btnDeviceAdmin.text = if (dpm.isAdminActive(admin))
                "Disable Device Admin (tap to remove)"
            else
                "Enable Device Admin (panic lock)"
        } catch (e: Exception) { /* ignore */ }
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
                    // Already enabled — offer to disable so user can uninstall if needed
                    androidx.appcompat.app.AlertDialog.Builder(this)
                        .setTitle("Disable Device Admin")
                        .setMessage("Disabling Device Admin removes the ability to lock your screen during Panic Mode.\n\nYou'll need to disable it if you want to uninstall Templar Shield.\n\nDisable it now?")
                        .setPositiveButton("Disable") { _, _ ->
                            dpm.removeActiveAdmin(admin)
                            binding.btnDeviceAdmin.text = "Enable Device Admin (panic lock)"
                            Toast.makeText(this, "Device Admin disabled — app can now be uninstalled", Toast.LENGTH_LONG).show()
                        }
                        .setNegativeButton("Keep Enabled", null)
                        .show()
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
        binding.btnExportSignatures.setOnClickListener {
            try {
                startActivity(Intent(this, SignatureImportActivity::class.java))
            } catch (e: Exception) { /* ignore */ }
        }
    }

    private fun setupV3Listeners() {
        // Kill switch
        binding.switchKillSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            prefs.edit().putBoolean("kill_switch_enabled", isChecked).apply()
        }

        // Ad/tracker blocking
        binding.switchAdBlock.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            prefs.edit().putBoolean("ad_block_enabled", isChecked).apply()
        }

        // DNS provider spinner
        binding.spinnerDnsProvider.setOnItemClickListener { _, _, position, _ ->
            val key = DNS_KEYS[position]
            prefs.edit().putString("dns_provider", key).apply()
            binding.layoutCustomDns.visibility = if (key == "custom") View.VISIBLE else View.GONE
        }

        // Custom DNS URL
        binding.etCustomDnsUrl.doAfterTextChanged { text ->
            prefs.edit().putString("dns_custom_url", text?.toString()?.trim().orEmpty()).apply()
        }

        // Per-app bypass list
        binding.btnAppBypassList.setOnClickListener {
            try {
                startActivity(Intent(this, VpnBypassActivity::class.java))
            } catch (e: Exception) {
                Toast.makeText(this, "Could not open bypass list", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun setupV4Listeners() {
        fun bindPref(switch: android.widget.CompoundButton, key: String) {
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isLoadingSettings) return@setOnCheckedChangeListener
                prefs.edit().putBoolean(key, isChecked).apply()
                notifyVpnRestartNeeded()
            }
        }
        bindPref(binding.switchLanSharing, "lan_sharing_enabled")
        bindPref(binding.switchIpv6Tunnel, "ipv6_tunnel_enabled")
        bindPref(binding.switchDaita, "daita_enabled")
        bindPref(binding.switchDnsLeakProtection, "dns_leak_protection")

        binding.switchAutoConnect.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            prefs.edit().putBoolean("auto_connect_enabled", isChecked).apply()
        }

        // Tor: bundled directly
        binding.switchTorRouting.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            if (isChecked) {
                prefs.edit().putBoolean("tor_routing_enabled", true).apply()
                val dialog = androidx.appcompat.app.AlertDialog.Builder(this)
                    .setTitle("Starting Tor")
                    .setMessage("Connecting to the Tor network...\nThis may take 30-60 seconds on first run.")
                    .setCancelable(false)
                    .create()
                dialog.show()
                TorManager.onBootstrapProgress = { pct, msg ->
                    runOnUiThread {
                        try { dialog.setMessage("$msg\n$pct%") } catch (e: Exception) { /* ignore */ }
                    }
                }
                TorManager.onReady = {
                    TorManager.onReady = null; TorManager.onError = null; TorManager.onBootstrapProgress = null
                    runOnUiThread {
                        try { dialog.dismiss() } catch (e: Exception) { /* ignore */ }
                        Toast.makeText(this, "Tor connected", Toast.LENGTH_SHORT).show()
                    }
                }
                TorManager.onError = { msg ->
                    TorManager.onReady = null; TorManager.onError = null; TorManager.onBootstrapProgress = null
                    runOnUiThread {
                        try { dialog.dismiss() } catch (e: Exception) { /* ignore */ }
                        isLoadingSettings = true
                        binding.switchTorRouting.isChecked = false
                        isLoadingSettings = false
                        prefs.edit().putBoolean("tor_routing_enabled", false).apply()
                        try {
                            androidx.appcompat.app.AlertDialog.Builder(this)
                                .setTitle("Tor Failed")
                                .setMessage(msg)
                                .setPositiveButton("OK", null).show()
                        } catch (e: Exception) { /* ignore */ }
                    }
                }
                TorManager.start(this, lifecycleScope)
            } else {
                prefs.edit().putBoolean("tor_routing_enabled", false).apply()
                TorManager.stop()
            }
        }

        // Anti-censorship: probe the endpoint list off the main thread
        binding.switchAntiCensorship.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            prefs.edit().putBoolean("anti_censorship_enabled", isChecked).apply()
            StealthWrapper.isEnabled = isChecked
            if (isChecked) {
                Thread {
                    val server = try { ShadowsocksClient.findWorkingServer() } catch (e: Exception) { null }
                    runOnUiThread {
                        try {
                            val msg = if (server != null) "Stealth Mode ON — endpoint: ${server.name}"
                            else "Stealth Mode ON — no Shadowsocks endpoint reachable, DPI headers still active"
                            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                        } catch (e: Exception) { /* ignore */ }
                    }
                }.start()
            } else {
                Toast.makeText(this, "Stealth Mode OFF", Toast.LENGTH_SHORT).show()
            }
        }

        // Quantum-resistant keys
        binding.switchQuantumResistant.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            prefs.edit().putBoolean("quantum_resistant_enabled", isChecked).apply()
            if (isChecked) {
                try {
                    QuantumCrypto.initialize(this)
                    Toast.makeText(this, QuantumCrypto.statusString(), Toast.LENGTH_SHORT).show()
                } catch (e: Exception) {
                    Toast.makeText(this, "Quantum crypto unavailable", Toast.LENGTH_SHORT).show()
                }
            }
        }

        binding.btnSaveMtu.setOnClickListener {
            val mtu = binding.etMtu.text?.toString()?.toIntOrNull()
            if (mtu == null || mtu < 1280 || mtu > 1500) {
                Toast.makeText(this, "MTU must be between 1280 and 1500", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            prefs.edit().putInt("vpn_mtu", mtu).apply()
            Toast.makeText(this, "MTU set to $mtu", Toast.LENGTH_SHORT).show()
            notifyVpnRestartNeeded()
        }

        // v4.0.0
        binding.switchBatterySaver.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            prefs.edit().putBoolean("battery_saver_mode", isChecked).apply()
            Toast.makeText(this, if (isChecked) "Battery Saver ON — scan interval extended to 6h" else "Battery Saver OFF", Toast.LENGTH_SHORT).show()
        }
        binding.switchWebrtcProtection.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            WebRtcBlocker.setEnabled(this, isChecked)
            Toast.makeText(this, if (isChecked) "WebRTC protection enabled" else "WebRTC protection disabled", Toast.LENGTH_SHORT).show()
        }
        binding.switchFullScanSchedule.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            prefs.edit().putBoolean("full_scan_enabled", isChecked).apply()
            if (isChecked) FullScanWorker.schedule(this)
            else FullScanWorker.cancel(this)
            Toast.makeText(this, if (isChecked) "Weekly scan scheduled" else "Weekly scan cancelled", Toast.LENGTH_SHORT).show()
        }
        binding.btnServerSelection.setOnClickListener {
            startActivity(Intent(this, com.valente.shieldos.ui.vpn.ServerSelectionActivity::class.java))
        }
        binding.btnFirewallRules.setOnClickListener {
            startActivity(Intent(this, com.valente.shieldos.ui.firewall.FirewallActivity::class.java))
        }
    }

    private fun isOrbotInstalled(): Boolean {
        return try { packageManager.getPackageInfo("org.torproject.android", 0); true }
        catch (e: Exception) {
            try { packageManager.getPackageInfo("org.torproject.torbrowser", 0); true }
            catch (e2: Exception) { false }
        }
    }

    private fun notifyVpnRestartNeeded() {
        if (modeManager.isVpnMonitorEnabled()) {
            Toast.makeText(this, "Turn Network Monitor off and on to apply", Toast.LENGTH_SHORT).show()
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

    private fun setupV5Listeners() {
        // Theme spinner
        binding.spinnerTheme.setOnItemClickListener { _, _, position, _ ->
            val key = THEME_KEYS[position]
            prefs.edit().putString("app_theme", key).apply()
            val mode = when (key) {
                "light"  -> AppCompatDelegate.MODE_NIGHT_NO
                "system" -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
                else     -> AppCompatDelegate.MODE_NIGHT_YES
            }
            AppCompatDelegate.setDefaultNightMode(mode)
            Toast.makeText(this, "Theme changed — applied immediately", Toast.LENGTH_SHORT).show()
        }

        // Log retention spinner
        binding.spinnerLogRetention.setOnItemClickListener { _, _, position, _ ->
            val days = LOG_RETENTION_DAYS[position]
            prefs.edit().putInt("log_retention_days", days).apply()
            binding.tvLogRetentionInfo.text = when (days) {
                -1 -> "Logs kept forever (no automatic deletion)"
                1 -> "Logs auto-deleted after 1 day"
                else -> "Logs auto-deleted after $days days"
            }
        }

        // Auto-export
        binding.switchAutoExport.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            prefs.edit().putBoolean("auto_export_enabled", isChecked).apply()
            Toast.makeText(
                this,
                if (isChecked) "Weekly auto-export enabled" else "Auto-export disabled",
                Toast.LENGTH_SHORT
            ).show()
        }
    }

    private fun setupV6Listeners() {
        fun bindDefaultPref(switch: android.widget.CompoundButton, key: String, onChanged: (Boolean) -> Unit = {}) {
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isLoadingSettings) return@setOnCheckedChangeListener
                defaultPrefs.edit().putBoolean(key, isChecked).apply()
                onChanged(isChecked)
            }
        }
        bindDefaultPref(binding.switchPhishingScanner, "phishing_scanner_enabled") { enabled ->
            if (enabled) requestNotificationAccessIfNeeded()
        }
        bindDefaultPref(binding.switchClipboardAutoClear, "clipboard_auto_clear")
        bindDefaultPref(binding.switchWifiGuard, "wifi_guard_enabled")
        bindDefaultPref(binding.switchOverlayProtection, "overlay_protection_enabled")
        bindDefaultPref(binding.switchExfiltrationDetection, "exfiltration_detection_enabled")

        binding.btnBackupRestore.setOnClickListener {
            try {
                startActivity(Intent(this, BackupActivity::class.java))
            } catch (e: Exception) {
                Toast.makeText(this, "Could not open Backup & Restore", Toast.LENGTH_SHORT).show()
            }
        }
    }

    /** The phishing scanner is a NotificationListenerService — it only runs once the user grants access. */
    private fun requestNotificationAccessIfNeeded() {
        try {
            val granted = androidx.core.app.NotificationManagerCompat
                .getEnabledListenerPackages(this).contains(packageName)
            if (granted) return
            androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Notification Access Needed")
                .setMessage("To scan notifications for phishing links, allow Templar Shield in the next screen.")
                .setPositiveButton("Open Settings") { _, _ ->
                    try {
                        startActivity(Intent(android.provider.Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    } catch (e: Exception) { /* settings screen unavailable */ }
                }
                .setNegativeButton("Not Now", null)
                .show()
        } catch (e: Exception) { /* ignore */ }
    }

    // v6.1.0: Combined WARP + local inspection mode
    private fun setupV61Listeners() {
        binding.switchWarpCombinedMode.setOnCheckedChangeListener { _, isChecked ->
            if (isLoadingSettings) return@setOnCheckedChangeListener
            if (isChecked) {
                // Stop any standalone WARP tunnel (can't share VPN slot)
                WarpManager.stopWarpTunnel(this)
                prefs.edit().putBoolean("warp_combined_mode", true).apply()
                // Restart NetworkMonitorService to pick up the new mode
                if (modeManager.isVpnMonitorEnabled()) {
                    val stopIntent = Intent(this, NetworkMonitorService::class.java).apply {
                        action = NetworkMonitorService.ACTION_STOP
                    }
                    startService(stopIntent)
                    android.os.Handler(mainLooper).postDelayed({
                        if (modeManager.isVpnMonitorEnabled()) {
                            val startIntent = Intent(this, NetworkMonitorService::class.java).apply {
                                action = NetworkMonitorService.ACTION_START
                            }
                            startService(startIntent)
                        }
                    }, 1500)
                }
                Toast.makeText(this, "Combined Mode ON — Inspection + IP hiding via WARP active", Toast.LENGTH_LONG).show()
            } else {
                prefs.edit().putBoolean("warp_combined_mode", false).apply()
                notifyVpnRestartNeeded()
                Toast.makeText(this, "Combined Mode OFF", Toast.LENGTH_SHORT).show()
            }
        }
    }
}
