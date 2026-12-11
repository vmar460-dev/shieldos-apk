package com.valente.shieldos.service

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication

/**
 * v10.0.0: USB Forensic Device Sentinel
 *
 * BroadcastReceiver that fires when any USB device is attached.
 * Checks the device's Vendor ID and Product ID against a blocklist of known
 * forensic acquisition hardware, and raises a CRITICAL notification if matched.
 *
 * Registered in AndroidManifest.xml for UsbManager.ACTION_USB_DEVICE_ATTACHED.
 */
class UsbSentinelService : BroadcastReceiver() {

    companion object {
        private const val NOTIFICATION_ID = 3010

        /**
         * Known forensic USB VID/PID pairs.
         * Key: VID (Int), Value: set of PIDs (or empty set = flag all PIDs for that vendor).
         *
         * Sources: Cellebrite, GrayShift, MSAB public hardware disclosures.
         */
        private val FORENSIC_VID_PID: Map<Int, Set<Int>> = mapOf(
            // Cellebrite UFED hardware (Apple mode VID + Cellebrite own VID)
            0x05AC to emptySet(), // Apple VID — also used by UFED in Apple communication mode
            0x2458 to emptySet(), // Cellebrite own VID
            // GrayShift GrayKey
            0x05C6 to setOf(0x9039, 0x9091), // Qualcomm EDL mode (used by GrayKey)
            // MSAB XRY
            0x04B8 to setOf(0x0005),          // Epson-based MSAB hardware
            // Oxygen Forensic Detective
            0x1BCF to emptySet(),
            // Generic: any USB device advertising class 0xFF (vendor-specific) on port 5555
            // is handled separately in the PID check below.
        )

        /** Vendor class 0xFF = vendor-specific; common for forensic extraction modes. */
        private const val CLASS_VENDOR_SPECIFIC = 0xFF
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != UsbManager.ACTION_USB_DEVICE_ATTACHED) return

        val prefs = context.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("usb_sentinel_enabled", true)) return

        val device: UsbDevice = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE) ?: return

        val detected = isForensicDevice(device)
        if (detected) {
            showForensicUsbNotification(context, device)
        }
    }

    private fun isForensicDevice(device: UsbDevice): Boolean {
        val vid = device.vendorId
        val pid = device.productId

        // 1. Check explicit VID/PID blocklist
        val pids = FORENSIC_VID_PID[vid]
        if (pids != null) {
            // empty set means flag all PIDs for this vendor
            if (pids.isEmpty() || pid in pids) return true
        }

        // 2. Check USB device class — vendor-specific (0xFF) on a device that has
        //    no recognised consumer profile may indicate forensic extraction hardware.
        val deviceClass = device.deviceClass
        if (deviceClass == CLASS_VENDOR_SPECIFIC) {
            // Additional heuristic: device name contains forensic keywords
            val name = (device.productName ?: "").lowercase()
            val manufacturer = (device.manufacturerName ?: "").lowercase()
            val forensicKeywords = listOf(
                "ufed", "cellebrite", "graykey", "grayshift", "xry", "msab",
                "axiom", "magnet", "extraction", "forensic", "edl", "firehose"
            )
            if (forensicKeywords.any { name.contains(it) || manufacturer.contains(it) }) {
                return true
            }
        }

        return false
    }

    private fun showForensicUsbNotification(context: Context, device: UsbDevice) {
        val openIntent = PendingIntent.getActivity(
            context, NOTIFICATION_ID,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val deviceLabel = device.productName
            ?: "VID:${device.vendorId.toString(16).uppercase()} PID:${device.productId.toString(16).uppercase()}"

        val notification = NotificationCompat.Builder(context, ShieldOSApplication.CHANNEL_THREATS)
            .setContentTitle("⚠️ Forensic USB Device Detected")
            .setContentText("Forensic USB device detected — possible extraction attempt: $deviceLabel")
            .setStyle(NotificationCompat.BigTextStyle().bigText(
                "A USB device matching known forensic acquisition hardware was attached.\n\n" +
                "Device: $deviceLabel\n" +
                "VID: ${device.vendorId.toString(16).uppercase()}  PID: ${device.productId.toString(16).uppercase()}\n\n" +
                "If you did not attach this device deliberately, disconnect it immediately."
            ))
            .setSmallIcon(R.drawable.ic_threat)
            .setContentIntent(openIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .build()

        try {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_ID, notification)
        } catch (e: SecurityException) { /* POST_NOTIFICATIONS not granted */ }
    }
}
