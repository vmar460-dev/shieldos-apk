package com.valente.shieldos.ui.dashboard

import android.app.Application
import androidx.lifecycle.*
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.core.ModeManager
import com.valente.shieldos.detection.ThreatScanner
import com.valente.shieldos.model.Threat
import com.valente.shieldos.model.ThreatSeverity
import com.valente.shieldos.service.ScanWorker
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class DashboardViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as ShieldOSApplication
    private val modeManager = ModeManager(application)

    val activeThreats: StateFlow<List<Threat>> = app.repository.activeThreats
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeThreatCount: StateFlow<Int> = app.repository.activeThreatCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val acknowledgedThreats: StateFlow<List<Threat>> = app.repository.acknowledgedThreats
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private val _isScanning = MutableLiveData(false)
    val isScanning: LiveData<Boolean> = _isScanning

    private val _scanMessage = MutableLiveData<String>()
    val scanMessage: LiveData<String> = _scanMessage

    val currentMode get() = modeManager.getCurrentMode()

    fun runManualScan() {
        if (_isScanning.value == true) return
        _isScanning.value = true
        viewModelScope.launch {
            try {
                val threats = withContext(Dispatchers.IO) {
                    ThreatScanner(getApplication(), app.database).runFullScan()
                }
                app.repository.upsertThreats(threats)
                ScanWorker.recordRiskSnapshot(app, threats)
                val critical = threats.count { it.severity == ThreatSeverity.CRITICAL }
                val high = threats.count { it.severity == ThreatSeverity.HIGH }
                _scanMessage.value = when {
                    threats.isEmpty() -> "No threats found ✓"
                    critical > 0 -> "⚠ $critical CRITICAL, $high HIGH threats found!"
                    else -> "${threats.size} threat(s) detected"
                }
            } catch (e: Exception) {
                _scanMessage.value = "Scan error: ${e.message}"
            } finally {
                _isScanning.value = false
            }
        }
    }

    fun acknowledgeAll() {
        viewModelScope.launch { app.repository.acknowledgeAll() }
    }

    fun acknowledgeById(id: Long) {
        viewModelScope.launch { app.repository.acknowledge(id) }
    }

    fun acknowledgeThreat(id: Long) {
        viewModelScope.launch { app.repository.acknowledgeThreat(id) }
    }

    fun acknowledgeByPackage(packageName: String) {
        viewModelScope.launch { app.repository.acknowledgeByPackage(packageName) }
    }

    fun restoreThreat(id: Long) {
        viewModelScope.launch { app.repository.restoreThreat(id) }
    }

    fun clearAcknowledged() {
        viewModelScope.launch { app.repository.deleteAcknowledged() }
    }

    fun rescheduleScans() {
        ScanWorker.schedule(getApplication())
    }

    /** Generate a security report as plain text for sharing. */
    suspend fun generateReport(): String = withContext(Dispatchers.IO) {
        val db = app.database
        val dateStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date())

        // Threats
        val allThreats = app.repository.getAllThreatsOnce()
        val activeCount = allThreats.count { !it.isAcknowledged }

        // Network events (last 24h)
        val since24h = System.currentTimeMillis() - 24 * 60 * 60 * 1000L
        val recentEvents = try {
            db.networkEventDao().getRecentSync(200)
        } catch (e: Exception) { emptyList() }
        val events24h = recentEvents.filter { it.timestamp >= since24h }
        val topDomains = events24h.groupBy { it.destIp }
            .entries.sortedByDescending { it.value.size }
            .take(10)

        // Blocked trackers
        val trackerCount = try {
            db.blockedQueryDao().countSince(since24h)
        } catch (e: Exception) { 0 }

        // Firewall blocks
        val firewallBlocks = try {
            db.firewallRuleDao().getActiveRules().sumOf { it.hitCount }
        } catch (e: Exception) { 0 }

        val sb = StringBuilder()
        sb.appendLine("================================================")
        sb.appendLine("    TEMPLAR SHIELD SECURITY REPORT")
        sb.appendLine("================================================")
        sb.appendLine("Generated: $dateStr")
        sb.appendLine()
        sb.appendLine("THREATS FOUND: $activeCount")
        if (allThreats.isNotEmpty()) {
            allThreats.filter { !it.isAcknowledged }.take(20).forEach { t ->
                sb.appendLine("  [${t.severity}] ${t.appName} (${t.packageName})")
                sb.appendLine("    → ${t.title}")
            }
        } else {
            sb.appendLine("  No active threats detected.")
        }
        sb.appendLine()
        sb.appendLine("NETWORK EVENTS (last 24h): ${events24h.size} connections")
        if (topDomains.isNotEmpty()) {
            sb.appendLine("Top 10 destinations:")
            topDomains.forEachIndexed { i, (ip, events) ->
                sb.appendLine("  ${i + 1}. $ip (${events.size}x) — ${events.firstOrNull()?.appName ?: "Unknown"}")
            }
        } else {
            sb.appendLine("  No network events recorded.")
        }
        sb.appendLine()
        sb.appendLine("TRACKERS BLOCKED (last 24h): $trackerCount")
        sb.appendLine()
        sb.appendLine("FIREWALL BLOCKS (total): $firewallBlocks")
        sb.appendLine()
        sb.appendLine("================================================")
        sb.appendLine("Templar Shield v5.0.0 — All analysis is on-device.")
        sb.appendLine("No data was sent to any server to generate this report.")
        sb.appendLine("================================================")
        sb.toString()
    }
}
