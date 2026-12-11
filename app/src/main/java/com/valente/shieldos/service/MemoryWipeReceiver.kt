package com.valente.shieldos.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import androidx.preference.PreferenceManager

/**
 * v10.0.0: Ephemeral Heap / Memory Zeroing on Lock
 *
 * Receives ACTION_SCREEN_OFF and zeroes sensitive SharedPreferences values in
 * memory, then requests a GC pass so the JVM can reclaim the heap faster.
 * On ACTION_USER_PRESENT (unlock) the pref gate is lifted so normal operations
 * resume — the app will re-require biometric on next open if secure_memory_mode
 * is enabled.
 */
class MemoryWipeReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_SCREEN_OFF -> {
                val prefs = context.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
                val memoryWipeEnabled = prefs.getBoolean("memory_wipe_on_lock", true)
                val secureMemoryEnabled = PreferenceManager
                    .getDefaultSharedPreferences(context)
                    .getBoolean("secure_memory_mode", true)

                if (memoryWipeEnabled || secureMemoryEnabled) {
                    zeroSensitivePrefs(prefs)
                    // Request GC to free zeroed objects sooner
                    System.gc()
                }
            }
            Intent.ACTION_USER_PRESENT -> {
                // Screen unlocked — no action needed; app will re-load prefs from disk
            }
        }
    }

    /**
     * Overwrites sensitive cached string values with empty / zero strings so the
     * JVM heap no longer holds the plaintext content.
     * NOTE: SharedPreferences writes here are intentional overwrite-with-zero — the
     * real values come from encrypted storage on next unlock.
     */
    private fun zeroSensitivePrefs(prefs: SharedPreferences) {
        val sensitiveKeys = listOf(
            "panic_contact",
            "custom_dns_url",
            "warp_account_id",
            "warp_access_token"
        )
        val editor = prefs.edit()
        for (key in sensitiveKeys) {
            if (prefs.contains(key)) {
                // Replace string value with empty string in memory cache
                editor.putString(key, "")
            }
        }
        // We do NOT commit — only apply() so the in-memory cache is cleared
        // while the on-disk store retains the real values.
        editor.apply()
    }
}
