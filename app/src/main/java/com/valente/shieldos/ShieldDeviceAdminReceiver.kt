package com.valente.shieldos

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent

/** Device admin component; only used for the force-lock policy (panic mode). */
class ShieldDeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onEnabled(context: Context, intent: Intent) {}
    override fun onDisabled(context: Context, intent: Intent) {}
}
