package com.valente.shieldos.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.valente.shieldos.network.NetworkMonitorService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                ShieldService.start(context)
                ScanWorker.schedule(context)
                val prefs = context.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
                if (prefs.getBoolean("auto_connect_enabled", false)) {
                    try {
                        val vpnIntent = Intent(context, NetworkMonitorService::class.java).apply {
                            action = NetworkMonitorService.ACTION_START
                        }
                        context.startForegroundService(vpnIntent)
                    } catch (e: Exception) { /* ignore */ }
                }
            }
        }
    }
}
