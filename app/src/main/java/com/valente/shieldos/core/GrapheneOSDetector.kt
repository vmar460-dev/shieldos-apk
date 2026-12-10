package com.valente.shieldos.core

import android.content.Context
import android.os.Build
import android.telephony.euicc.EuiccManager
import com.valente.shieldos.detection.MalwareSignatures

object GrapheneOSDetector {

    /**
     * GrapheneOS ships on Pixel hardware so Build.MANUFACTURER is "Google".
     * It does NOT ship with GMS/Play Services.
     * Additionally, EuiccManager may differ, but absence of GMS is the primary signal.
     */
    fun detect(context: Context): Boolean {
        val manufacturerIsGoogle = Build.MANUFACTURER.equals("Google", ignoreCase = true)
        val hasGms = hasGmsInstalled(context)
        return manufacturerIsGoogle && !hasGms
    }

    fun hasGmsInstalled(context: Context): Boolean {
        return try {
            context.packageManager.getPackageInfo("com.google.android.gms", 0)
            true
        } catch (e: Exception) {
            false
        }
    }

    fun hasPlayStore(context: Context): Boolean {
        return try {
            context.packageManager.getPackageInfo("com.android.vending", 0)
            true
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Returns a human-readable summary of detection signals.
     */
    fun getDetectionReport(context: Context): Map<String, Boolean> = mapOf(
        "Manufacturer is Google" to Build.MANUFACTURER.equals("Google", ignoreCase = true),
        "GMS (Play Services) installed" to hasGmsInstalled(context),
        "Play Store installed" to hasPlayStore(context),
        "Security patch present" to Build.VERSION.SECURITY_PATCH.isNotEmpty()
    )
}
