package com.valente.shieldos.service

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.telephony.TelephonyManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.preference.PreferenceManager
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication

/**
 * v7.0.0 — SIM Swap Detection
 *
 * Stores the original SIM serial + operator + phone number in EncryptedSharedPreferences
 * on first run. On every boot / SIM state change, it re-reads and compares. If changed,
 * it sends a HIGH-priority notification.
 *
 * Pref key: "sim_guard_enabled" (default: true)
 * Required permission: READ_PHONE_STATE (declared in manifest)
 *
 * Usage: Call SimGuardService.checkAndStore(context) on app launch and in BootReceiver.
 *        Register SimStateReceiver in manifest for ACTION_SIM_STATE_CHANGED.
 */
object SimGuardService {

    private const val TAG = "SimGuardService"
    private const val ENCRYPTED_PREFS_NAME = "sim_guard_secure"
    const val PREF_ENABLED = "sim_guard_enabled"
    private const val NOTIFICATION_ID = 7002

    // Keys inside EncryptedSharedPreferences
    private const val KEY_SIM_SERIAL = "sim_serial"
    private const val KEY_OPERATOR = "sim_operator"
    private const val KEY_PHONE = "sim_phone"

    /**
     * BroadcastReceiver registered in AndroidManifest for SIM state changes.
     */
    class SimStateReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == "android.intent.action.SIM_STATE_CHANGED") {
                checkAndStore(context)
            }
        }
    }

    /** Call on first launch and after every SIM state change. */
    fun checkAndStore(context: Context) {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        if (!prefs.getBoolean(PREF_ENABLED, true)) return

        try {
            val (serial, operator, phone) = readCurrentSim(context) ?: return
            val encrypted = getEncryptedPrefs(context)

            val storedSerial = encrypted.getString(KEY_SIM_SERIAL, null)
            val storedOperator = encrypted.getString(KEY_OPERATOR, null)

            if (storedSerial == null) {
                // First run — store baseline
                encrypted.edit()
                    .putString(KEY_SIM_SERIAL, serial)
                    .putString(KEY_OPERATOR, operator)
                    .putString(KEY_PHONE, phone)
                    .apply()
                Log.i(TAG, "SIM baseline stored: operator=$operator")
                return
            }

            // Compare — flag if serial OR operator changed (phone number may not be available)
            val serialChanged = serial.isNotBlank() && storedSerial.isNotBlank() && serial != storedSerial
            val operatorChanged = operator.isNotBlank() && storedOperator != null && operator != storedOperator

            if (serialChanged || operatorChanged) {
                Log.w(TAG, "SIM change detected! was=$storedOperator now=$operator")
                sendSimSwapAlert(context, storedOperator ?: "unknown", operator)

                // Update stored values to the new SIM
                encrypted.edit()
                    .putString(KEY_SIM_SERIAL, serial)
                    .putString(KEY_OPERATOR, operator)
                    .putString(KEY_PHONE, phone)
                    .apply()
            }
        } catch (e: SecurityException) {
            Log.w(TAG, "No READ_PHONE_STATE permission: ${e.message}")
        } catch (e: Exception) {
            Log.e(TAG, "SIM guard error: ${e.message}")
        }
    }

    private fun readCurrentSim(context: Context): Triple<String, String, String>? {
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager ?: return null

        return try {
            val operator = tm.networkOperatorName ?: ""
            val phone = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                try { @Suppress("DEPRECATION") tm.line1Number ?: "" } catch (e: Exception) { "" }
            } else { "" }
            // Serial is not reliably accessible on Android 10+ without privileged permission;
            // we use operator + phone as the proxy identifier
            val serial = "$operator|$phone"
            Triple(serial, operator, phone)
        } catch (e: SecurityException) { null }
    }

    private fun getEncryptedPrefs(context: Context): android.content.SharedPreferences {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        return EncryptedSharedPreferences.create(
            context,
            ENCRYPTED_PREFS_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    private fun sendSimSwapAlert(context: Context, oldOperator: String, newOperator: String) {
        val openIntent = PendingIntent.getActivity(
            context, NOTIFICATION_ID,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = NotificationCompat.Builder(context, ShieldOSApplication.CHANNEL_THREATS)
            .setContentTitle("⚠️ SIM Change Detected!")
            .setContentText("If you didn't do this, someone may be stealing your phone number")
            .setStyle(NotificationCompat.BigTextStyle().bigText(
                "Your SIM operator changed from \"$oldOperator\" to \"$newOperator\". " +
                "If you didn't swap your SIM card, contact your carrier immediately — " +
                "someone may be conducting a SIM swap attack to steal your 2FA codes."
            ))
            .setSmallIcon(R.drawable.ic_threat)
            .setContentIntent(openIntent)
            .setAutoCancel(false)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .build()

        try {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_ID, notification)
        } catch (e: SecurityException) { /* POST_NOTIFICATIONS not granted */ }
    }
}
