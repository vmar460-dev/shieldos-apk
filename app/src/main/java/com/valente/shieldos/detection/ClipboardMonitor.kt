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

    private val listener = ClipboardManager.OnPrimaryClipChangedListener {
        lastClipChangeAt = System.currentTimeMillis()
        clipChangeCount++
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
        clipboard = null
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
