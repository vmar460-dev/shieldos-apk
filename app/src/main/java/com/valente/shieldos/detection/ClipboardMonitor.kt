package com.valente.shieldos.detection

import android.app.AppOpsManager
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build

/**
 * Watches clipboard changes and reports which user-installed apps are
 * allowed to read the clipboard.
 */
class ClipboardMonitor(context: Context) {

    private val appContext = context.applicationContext
    private var clipboard: ClipboardManager? = null
    private var registered = false

    @Volatile var lastClipChangeAt: Long = 0L
        private set
    @Volatile var clipChangeCount: Int = 0
        private set

    private val sensitiveHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private var clearRunnable: Runnable? = null
    private val creditCardRegex = Regex("""\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b""")
    private val hexKeyRegex = Regex("[0-9a-fA-F]{64,}")

    private val listener = ClipboardManager.OnPrimaryClipChangedListener {
        lastClipChangeAt = System.currentTimeMillis()
        clipChangeCount++
        try {
            val prefs = androidx.preference.PreferenceManager.getDefaultSharedPreferences(appContext)
            if (prefs.getBoolean("clipboard_auto_clear", true)) {
                checkSensitiveClipboardData()
            }
        } catch (e: Exception) { /* never crash the clipboard listener */ }
    }

    fun start() {
        if (registered) return
        try {
            clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            clipboard?.addPrimaryClipChangedListener(listener)
            registered = clipboard != null
        } catch (e: Exception) {
            registered = false
        }
    }

    fun stop() {
        if (!registered) return
        try {
            clipboard?.removePrimaryClipChangedListener(listener)
        } catch (e: Exception) { /* ignore */ }
        registered = false
        clearRunnable?.let { sensitiveHandler.removeCallbacks(it) }
        clearRunnable = null
        clipboard = null
    }

    private fun checkSensitiveClipboardData() {
        val text = try {
            clipboard?.primaryClip?.getItemAt(0)?.text?.toString() ?: return
        } catch (e: Exception) { return }
    
        val isSensitive = creditCardRegex.containsMatchIn(text) ||
            text.contains("-----BEGIN") ||
            hexKeyRegex.containsMatchIn(text) ||
            text.trim().split(Regex("\\s+")).let { words ->
                words.size in listOf(12, 24) && words.all { it.matches(Regex("[a-z]{3,8}")) }
            }
    
        if (!isSensitive) {
            // Clipboard was replaced by something harmless — don't wipe it later
            clearRunnable?.let { sensitiveHandler.removeCallbacks(it) }
            clearRunnable = null
            return
        }
    
        // Show notification
        showSensitiveDataAlert()
    
        // Schedule auto-clear after 30s
        clearRunnable?.let { sensitiveHandler.removeCallbacks(it) }
        clearRunnable = Runnable {
            try {
                clipboard?.setPrimaryClip(android.content.ClipData.newPlainText("", ""))
            } catch (e: Exception) { /* ignore */ }
        }.also { sensitiveHandler.postDelayed(it, 30_000) }
    }

    private fun showSensitiveDataAlert() {
        val nm = appContext.getSystemService(Context.NOTIFICATION_SERVICE) as android.app.NotificationManager
        val channelId = "clipboard_alerts"
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            val ch = android.app.NotificationChannel(channelId, "Clipboard Security", android.app.NotificationManager.IMPORTANCE_HIGH)
            nm.createNotificationChannel(ch)
        }
        val n = androidx.core.app.NotificationCompat.Builder(appContext, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Sensitive data in clipboard")
            .setContentText("Credit card, private key, or seed phrase detected — will auto-clear in 30s")
            .setPriority(androidx.core.app.NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        nm.notify("clipboard_sensitive".hashCode(), n)
    }

    /**
     * Packages (third-party only — system apps and ourselves are skipped) whose
     * "android:read_clipboard" app-op is MODE_ALLOWED.
     */
    @Suppress("DEPRECATION")
    fun getRecentClipboardAccessors(): List<String> {
        val result = mutableListOf<String>()
        val appOps = try {
            appContext.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
        } catch (e: Exception) {
            null
        } ?: return result

        val apps = try {
            appContext.packageManager.getInstalledApplications(0)
        } catch (e: Exception) {
            emptyList()
        }

        for (app in apps) {
            if (app.packageName == appContext.packageName) continue
            if (app.flags and ApplicationInfo.FLAG_SYSTEM != 0) continue
            try {
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    appOps.unsafeCheckOpNoThrow(OP_READ_CLIPBOARD, app.uid, app.packageName)
                } else {
                    appOps.checkOpNoThrow(OP_READ_CLIPBOARD, app.uid, app.packageName)
                }
                if (mode == AppOpsManager.MODE_ALLOWED) result += app.packageName
            } catch (e: Exception) {
                // Op unknown on this Android version or not queryable — skip
            }
        }
        return result
    }

    private companion object {
        const val OP_READ_CLIPBOARD = "android:read_clipboard"
    }
}
