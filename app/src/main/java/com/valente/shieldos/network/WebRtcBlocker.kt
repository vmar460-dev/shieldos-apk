package com.valente.shieldos.network

import android.content.Context

object WebRtcBlocker {
    val STUN_DOMAINS = setOf(
        "stun.l.google.com", "stun1.l.google.com", "stun2.l.google.com",
        "stun3.l.google.com", "stun4.l.google.com", "stun.cloudflare.com",
        "stun.services.mozilla.com", "stun.ekiga.net", "stun.ideasip.com"
    )
    val STUN_PORTS = setOf(3478, 5349, 19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309)
    private const val PREFS_NAME = "shield_prefs"
    private const val PREF_KEY = "webrtc_protection_enabled"

    fun isEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(PREF_KEY, true)

    fun setEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(PREF_KEY, enabled).apply()
    }

    fun isStunPort(port: Int): Boolean = port in STUN_PORTS
    fun isStunDomain(domain: String): Boolean = STUN_DOMAINS.any { domain.endsWith(it) }

    fun shouldBlock(context: Context, destPort: Int, destDomain: String? = null): Boolean {
        if (!isEnabled(context)) return false
        if (isStunPort(destPort)) return true
        if (destDomain != null && isStunDomain(destDomain)) return true
        return false
    }
}
