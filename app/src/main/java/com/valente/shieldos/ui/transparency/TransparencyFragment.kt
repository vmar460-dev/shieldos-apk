package com.valente.shieldos.ui.transparency

import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.fragment.app.Fragment
import com.valente.shieldos.R
import com.valente.shieldos.network.WarpManager

class TransparencyFragment : Fragment() {

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View? {
        return inflater.inflate(R.layout.fragment_transparency, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val prefs = requireContext().getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)

        val tvWarpStatus = view.findViewById<TextView>(R.id.tvWarpStatus)
        val tvTorStatus = view.findViewById<TextView>(R.id.tvTorStatus)
        val tvShadowsocksStatus = view.findViewById<TextView>(R.id.tvShadowsocksStatus)

        val warpEnabled = WarpManager.isEnabled(requireContext())
        val torEnabled = prefs.getBoolean("tor_routing_enabled", false)
        val shadowsocksEnabled = prefs.getBoolean("shadowsocks_enabled", false)

        tvWarpStatus.text = if (warpEnabled) "ON" else "OFF"
        tvTorStatus.text = if (torEnabled) "ON" else "OFF"
        tvShadowsocksStatus.text = if (shadowsocksEnabled) "ON" else "OFF"

        // v10.0.0: Add Process Security section programmatically
        addProcessSecuritySection(view, prefs)
    }

    /**
     * v10.0.0: App Process Isolation Indicator
     * Shows forensic exposure indicators inline below the existing transparency rows.
     */
    private fun addProcessSecuritySection(root: View, prefs: android.content.SharedPreferences) {
        val scrollView = root as? ScrollView ?: return
        val container = scrollView.getChildAt(0) as? LinearLayout ?: return
        val ctx = requireContext()

        val divider = View(ctx).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 1
            ).also { it.setMargins(0, dpToPx(ctx, 16), 0, dpToPx(ctx, 16)) }
            setBackgroundColor(0xFF888888.toInt())
        }
        container.addView(divider)

        val sectionTitle = TextView(ctx).apply {
            text = "PROCESS SECURITY — Forensic Exposure"
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).also { it.bottomMargin = dpToPx(ctx, 8) }
            setTextColor(0xFFFF6600.toInt())
            textSize = 16f
        }
        container.addView(sectionTitle)

        for ((label, value, ok) in buildProcessSecurityIndicators(ctx, prefs)) {
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).also { it.bottomMargin = dpToPx(ctx, 8) }
            }
            val tvLabel = TextView(ctx).apply {
                text = label
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val tvValue = TextView(ctx).apply {
                text = value
                setTextColor(if (ok) 0xFF00C853.toInt() else 0xFFFF3D00.toInt())
            }
            row.addView(tvLabel)
            row.addView(tvValue)
            container.addView(row)
        }
    }

    private data class Indicator(val label: String, val value: String, val ok: Boolean)

    private fun buildProcessSecurityIndicators(
        ctx: Context,
        prefs: android.content.SharedPreferences
    ): List<Indicator> {
        val list = mutableListOf<Indicator>()
        val defPrefs = androidx.preference.PreferenceManager.getDefaultSharedPreferences(ctx)

        val backupAllowed = try {
            ctx.packageManager.getApplicationInfo(ctx.packageName, 0)
                .flags and android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP != 0
        } catch (e: Exception) { false }

        list += Indicator("🔒 FLAG_SECURE (screenshot block)", "ACTIVE", true)
        list += Indicator(
            "💾 Backup (android:allowBackup)",
            if (backupAllowed) "ENABLED ⚠️" else "BLOCKED ✓", !backupAllowed
        )
        val memWipe = prefs.getBoolean("memory_wipe_on_lock", true)
        list += Indicator("🧹 Memory Wipe on Screen Lock", if (memWipe) "ON ✓" else "OFF", memWipe)
        val secMem = defPrefs.getBoolean("secure_memory_mode", true)
        list += Indicator("🔐 Secure Memory Mode", if (secMem) "ON ✓" else "OFF", secMem)
        val usbSentinel = prefs.getBoolean("usb_sentinel_enabled", true)
        list += Indicator("🔌 USB Forensic Detection", if (usbSentinel) "ON ✓" else "OFF", usbSentinel)
        val adbMonitor = defPrefs.getBoolean("adb_forensic_port_monitor", true)
        list += Indicator("📡 ADB Forensic Port Monitor", if (adbMonitor) "ON ✓" else "OFF", adbMonitor)
        val notifSuppressed = prefs.getBoolean("hide_notification_content", true)
        list += Indicator("🔕 Notification Content Suppressed", if (notifSuppressed) "YES ✓" else "NO", notifSuppressed)
        list += Indicator("🏗️ Isolated Services", "N/A (single-process design)", true)
        return list
    }

    private fun dpToPx(ctx: Context, dp: Int): Int =
        (dp * ctx.resources.displayMetrics.density).toInt()
}
