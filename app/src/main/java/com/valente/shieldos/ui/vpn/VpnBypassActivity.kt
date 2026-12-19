package com.valente.shieldos.ui.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.valente.shieldos.databinding.ActivityVpnBypassBinding
import com.valente.shieldos.network.NetworkMonitorService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray

class VpnBypassActivity : AppCompatActivity() {

    private lateinit var binding: ActivityVpnBypassBinding
    private lateinit var adapter: AppBypassAdapter
    private val prefs by lazy { getSharedPreferences("shield_prefs", Context.MODE_PRIVATE) }

    companion object {
        const val PREF_BYPASS_LIST = "vpn_bypass_list"
        private const val MULLVAD_PKG = "net.mullvad.mullvadvpn"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityVpnBypassBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        adapter = AppBypassAdapter { _, _ ->
            saveBypassList()
            updateBypassBadge()
        }
        binding.rvApps.layoutManager = LinearLayoutManager(this)
        binding.rvApps.adapter = adapter

        lifecycleScope.launch {
            val items = withContext(Dispatchers.IO) { loadApps() }
            adapter.setFullList(items)
            updateBypassBadge()
        }

        setupSearchAndFilters()
    }

    private fun setupSearchAndFilters() {
        // Search bar
        binding.etSearch.doAfterTextChanged { text ->
            adapter.filter(text?.toString() ?: "")
        }

        // Category buttons
        binding.btnCatAll.setOnClickListener { adapter.filterByCategory(AppCategory.ALL) }
        binding.btnCatBrowsers.setOnClickListener { adapter.filterByCategory(AppCategory.BROWSERS) }
        binding.btnCatBanking.setOnClickListener { adapter.filterByCategory(AppCategory.BANKING) }
        binding.btnCatSocial.setOnClickListener { adapter.filterByCategory(AppCategory.SOCIAL) }
        binding.btnCatStreaming.setOnClickListener { adapter.filterByCategory(AppCategory.STREAMING) }
        binding.btnCatOther.setOnClickListener { adapter.filterByCategory(AppCategory.OTHER) }

        // Quick select
        binding.btnBypassBrowsers.setOnClickListener {
            adapter.bypassCategory(AppCategory.BROWSERS, true)
            saveBypassList()
            updateBypassBadge()
            Toast.makeText(this, "All browser apps set to bypass", Toast.LENGTH_SHORT).show()
        }
        binding.btnBypassBanking.setOnClickListener {
            adapter.bypassCategory(AppCategory.BANKING, true)
            saveBypassList()
            updateBypassBadge()
            Toast.makeText(this, "All banking apps set to bypass", Toast.LENGTH_SHORT).show()
        }

        // Sort toggle
        binding.btnSortToggle.setOnClickListener {
            val label = adapter.toggleSort()
            binding.btnSortToggle.text = label
        }

        // Bypass ALL installed (non-system) apps
        binding.btnBypassAll.setOnClickListener {
            lifecycleScope.launch {
                val allPackages = withContext(Dispatchers.IO) {
                    try {
                        packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
                            .filter { appInfo ->
                                (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) == 0
                            }
                            .map { it.packageName }
                    } catch (e: Exception) {
                        emptyList()
                    }
                }
                val count = allPackages.size
                // Merge into SharedPreferences bypass list directly
                val existing = loadBypassSet().toMutableSet()
                existing.addAll(allPackages)
                val json = JSONArray(existing.toList()).toString()
                prefs.edit().putString(PREF_BYPASS_LIST, json).apply()
                // Reload UI
                val items = withContext(Dispatchers.IO) { loadApps() }
                adapter.setFullList(items)
                updateBypassBadge()
                Toast.makeText(
                    this@VpnBypassActivity,
                    "✓ All $count apps will bypass the VPN — tap Save",
                    Toast.LENGTH_LONG
                ).show()
            }
        }

        // Clear bypass list
        binding.btnClearBypass.setOnClickListener {
            prefs.edit().remove(PREF_BYPASS_LIST).apply()
            lifecycleScope.launch {
                val items = withContext(Dispatchers.IO) { loadApps() }
                adapter.setFullList(items)
                updateBypassBadge()
            }
            Toast.makeText(this, "Bypass list cleared", Toast.LENGTH_SHORT).show()
        }
    }

    private fun updateBypassBadge() {
        val count = adapter.bypassCount()
        binding.tvBypassCount.text = "$count bypassed"
    }

    private fun loadApps(): List<AppBypassItem> {
        val savedList = loadBypassSet()
        val pm = packageManager
        val installedApps = try {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        } catch (e: Exception) {
            emptyList()
        }

        return installedApps
            .filter { appInfo ->
                // Exclude system apps, keep user-installed ones + Mullvad
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val isMullvad = appInfo.packageName == MULLVAD_PKG
                (!isSystem || isMullvad) && appInfo.packageName != packageName
            }
            .mapNotNull { appInfo ->
                try {
                    val name = pm.getApplicationLabel(appInfo).toString()
                    val icon = try { pm.getApplicationIcon(appInfo.packageName) } catch (e: Exception) { null }
                    // Mullvad is pre-checked by default if present and not in saved list yet
                    val bypassed = if (savedList.isNotEmpty()) {
                        savedList.contains(appInfo.packageName)
                    } else {
                        appInfo.packageName == MULLVAD_PKG
                    }
                    AppBypassItem(appInfo.packageName, name, icon, bypassed)
                } catch (e: Exception) {
                    null
                }
            }
            .sortedBy { it.appName.lowercase() }
    }

    private fun saveBypassList() {
        val current = adapter.currentList
        val bypassed = current.filter { it.isBypassed }.map { it.packageName }
        val json = JSONArray(bypassed).toString()
        prefs.edit().putString(PREF_BYPASS_LIST, json).apply()
    }

    private fun loadBypassSet(): Set<String> {
        val json = prefs.getString(PREF_BYPASS_LIST, null) ?: return emptySet()
        return try {
            val arr = JSONArray(json)
            (0 until arr.length()).map { arr.getString(it) }.toSet()
        } catch (e: Exception) {
            emptySet()
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        onBackPressedDispatcher.onBackPressed()
        return true
    }

    override fun onStop() {
        super.onStop()
        // Restart VPN if it was running so bypass list takes effect immediately
        val prefs2 = getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
        if (prefs2.getBoolean("vpn_monitor_enabled", false)) {
            val prepare = VpnService.prepare(this)
            if (prepare == null) {
                // VPN permission already granted — restart service
                stopService(Intent(this, NetworkMonitorService::class.java))
                val start = Intent(this, NetworkMonitorService::class.java).apply {
                    action = NetworkMonitorService.ACTION_START
                }
                startForegroundService(start)
                Toast.makeText(this, "VPN restarted — bypass list applied", Toast.LENGTH_SHORT).show()
            }
        }
    }
}
