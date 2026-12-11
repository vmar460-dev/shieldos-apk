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
                    ThreatScanner(getApplication()).runFullScan()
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

    fun restoreThreat(id: Long) {
        viewModelScope.launch { app.repository.restoreThreat(id) }
    }

    fun clearAcknowledged() {
        viewModelScope.launch { app.repository.deleteAcknowledged() }
    }

    fun rescheduleScans() {
        ScanWorker.schedule(getApplication())
    }
}
