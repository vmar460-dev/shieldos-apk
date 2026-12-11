package com.valente.shieldos.service

import android.app.PendingIntent
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.lifecycle.LifecycleService
import androidx.preference.PreferenceManager
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
import org.json.JSONObject

/**
 * v7.0.0 — Bluetooth Tracking Detector
 *
 * Uses BLE scanning to detect tracking beacons that follow the user:
 *   - Same MAC address seen across multiple sessions (> 7 days) → Stalker tracker
 *   - Device changing names frequently → Tracking beacon behavior
 *
 * Pref key: "bluetooth_guard_enabled" (default: true)
 * Required permissions: BLUETOOTH_SCAN, BLUETOOTH_CONNECT (declared in manifest)
 */
class BluetoothGuardService : LifecycleService() {

    private var scanner: BluetoothLeScanner? = null
    private val TAG = "BluetoothGuardService"

    companion object {
        const val PREF_ENABLED = "bluetooth_guard_enabled"
        private const val PREFS_BT_DEVICES = "bt_guard_devices"
        private const val STALKER_DAYS_THRESHOLD = 7L
        private const val NOTIFICATION_ID = 7001

        /** Store / update a device sighting in SharedPreferences. Returns true if it's a new tracking alert. */
        fun recordSighting(context: Context, mac: String, name: String): Boolean {
            val prefs = context.getSharedPreferences(PREFS_BT_DEVICES, Context.MODE_PRIVATE)
            val key = "dev_${mac.replace(":", "_")}"
            val existing = prefs.getString(key, null)
            val now = System.currentTimeMillis()

            if (existing == null) {
                // First time we see this device
                val json = JSONObject().apply {
                    put("mac", mac)
                    put("name", name)
                    put("firstName", now)
                    put("lastSeen", now)
                    put("seenCount", 1)
                    put("nameHistory", name)
                }
                prefs.edit().putString(key, json.toString()).apply()
                return false
            }

            val json = JSONObject(existing)
            val firstSeen = json.optLong("firstName", now)
            val lastSeenName = json.optString("name", "")
            val nameHistory = json.optString("nameHistory", "")
            val seenCount = json.optInt("seenCount", 1) + 1
            val nameChanged = lastSeenName != name && !nameHistory.contains(name)

            json.put("lastSeen", now)
            json.put("seenCount", seenCount)
            if (nameChanged) {
                json.put("nameHistory", "$nameHistory|$name")
                json.put("name", name)
            }
            prefs.edit().putString(key, json.toString()).apply()

            val daysTracked = (now - firstSeen) / (1000 * 60 * 60 * 24)
            val nameChanges = json.optString("nameHistory", "").split("|").filter { it.isNotBlank() }.size

            return daysTracked >= STALKER_DAYS_THRESHOLD || nameChanges >= 3
        }

        fun start(context: Context) {
            val prefs = PreferenceManager.getDefaultSharedPreferences(context)
            if (!prefs.getBoolean(PREF_ENABLED, true)) return
            if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)) return

            val intent = Intent(context, BluetoothGuardService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, BluetoothGuardService::class.java))
        }
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            handleScanResult(result)
        }

        override fun onBatchScanResults(results: List<ScanResult>) {
            results.forEach { handleScanResult(it) }
        }

        override fun onScanFailed(errorCode: Int) {
            Log.w(TAG, "BLE scan failed: $errorCode")
        }
    }

    override fun onCreate() {
        super.onCreate()
        startForegroundNotification()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        startScanning()
        return START_STICKY
    }

    override fun onDestroy() {
        stopScanning()
        super.onDestroy()
    }

    private fun startForegroundNotification() {
        val notification = NotificationCompat.Builder(this, ShieldOSApplication.CHANNEL_THREATS)
            .setContentTitle("Bluetooth Guard Active")
            .setContentText("Monitoring for Bluetooth tracking devices")
            .setSmallIcon(R.drawable.ic_threat)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
        startForeground(9999, notification)
    }

    private fun startScanning() {
        val prefs = PreferenceManager.getDefaultSharedPreferences(this)
        if (!prefs.getBoolean(PREF_ENABLED, true)) { stopSelf(); return }

        try {
            val btManager = getSystemService(BLUETOOTH_SERVICE) as? BluetoothManager ?: return
            val btAdapter = btManager.adapter ?: return
            if (!btAdapter.isEnabled) return

            scanner = btAdapter.bluetoothLeScanner
            val settings = ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
                .build()

            scanner?.startScan(null, settings, scanCallback)
            Log.i(TAG, "BLE scan started")
        } catch (e: SecurityException) {
            Log.w(TAG, "No BLE scan permission: ${e.message}")
            stopSelf()
        } catch (e: Exception) {
            Log.e(TAG, "BLE scan start error: ${e.message}")
            stopSelf()
        }
    }

    private fun stopScanning() {
        try {
            scanner?.stopScan(scanCallback)
        } catch (e: Exception) { /* ignore */ }
    }

    private fun handleScanResult(result: ScanResult) {
        try {
            val mac = result.device.address ?: return
            val name = try { result.device.name ?: "Unknown" } catch (e: SecurityException) { "Unknown" }
            val isAlert = recordSighting(this, mac, name)

            if (isAlert) {
                sendTrackingAlert(mac, name)
            }
        } catch (e: Exception) { /* ignore individual scan errors */ }
    }

    private fun sendTrackingAlert(mac: String, name: String) {
        val openIntent = PendingIntent.getActivity(
            this, mac.hashCode(),
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = NotificationCompat.Builder(this, ShieldOSApplication.CHANNEL_THREATS)
            .setContentTitle("Bluetooth Tracker Detected!")
            .setContentText("'$name' ($mac) has been following you for 7+ days")
            .setSmallIcon(R.drawable.ic_threat)
            .setContentIntent(openIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()

        try {
            NotificationManagerCompat.from(this).notify(NOTIFICATION_ID + mac.hashCode(), notification)
        } catch (e: SecurityException) { /* POST_NOTIFICATIONS not granted */ }
    }
}
