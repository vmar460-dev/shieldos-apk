package com.valente.shieldos.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.preference.PreferenceManager
import org.json.JSONArray
import org.json.JSONObject

class WifiGuardService : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        if (!prefs.getBoolean("wifi_guard_enabled", true)) return

        val action = intent.action ?: return
        if (action != WifiManager.NETWORK_STATE_CHANGED_ACTION &&
            action != WifiManager.WIFI_STATE_CHANGED_ACTION) return

        val wifiManager = context.applicationContext
            .getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        @Suppress("DEPRECATION")
        val wifiInfo = wifiManager.connectionInfo ?: return
        @Suppress("DEPRECATION")
        val ssid = wifiInfo.ssid?.removePrefix("\"")?.removeSuffix("\"") ?: return
        @Suppress("DEPRECATION")
        val bssid = wifiInfo.bssid ?: return

        if (ssid.isBlank() || ssid == "<unknown ssid>" || bssid == "02:00:00:00:00:00") return

        val knownJson = prefs.getString("wifi_known_networks", "{}") ?: "{}"
        val known = try { JSONObject(knownJson) } catch (e: Exception) { JSONObject() }

        if (known.has(ssid)) {
            val knownBssids = known.getJSONArray(ssid)
            var found = false
            for (i in 0 until knownBssids.length()) {
                if (knownBssids.getString(i) == bssid) { found = true; break }
            }
            if (!found) {
                showEvilTwinAlert(context, ssid, bssid)
                knownBssids.put(bssid)
                known.put(ssid, knownBssids)
            }
        } else {
            val arr = JSONArray()
            arr.put(bssid)
            known.put(ssid, arr)
        }

        prefs.edit().putString("wifi_known_networks", known.toString()).apply()
    }

    private fun showEvilTwinAlert(context: Context, ssid: String, bssid: String) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channelId = "wifi_guard"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(channelId, "WiFi Security", NotificationManager.IMPORTANCE_HIGH)
            nm.createNotificationChannel(ch)
        }
        val n = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Possible Evil Twin WiFi!")
            .setContentText("\"$ssid\" seen before with different router. Someone may be intercepting traffic!")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        nm.notify(("wifi_$bssid").hashCode(), n)
    }
}
