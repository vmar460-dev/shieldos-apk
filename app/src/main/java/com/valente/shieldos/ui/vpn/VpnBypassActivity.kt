package com.valente.shieldos.ui.vpn

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.valente.shieldos.databinding.ActivityVpnBypassBinding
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

        adapter = AppBypassAdapter { item, _ ->
            saveBypassList()
        }
        binding.rvApps.layoutManager = LinearLayoutManager(this)
        binding.rvApps.adapter = adapter

        lifecycleScope.launch {
            val items = withContext(Dispatchers.IO) { loadApps() }
            adapter.submitList(items)
        }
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
}
