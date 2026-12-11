package com.valente.shieldos.detection

import android.content.Context
import java.util.concurrent.ConcurrentHashMap

/**
 * Static, on-device threat intelligence: known-bad destination IPs plus the
 * user's own blocklist (persisted in shield_prefs).
 */
object ThreatIntelligence {

    val KNOWN_BAD_IPS: Set<String> = setOf(
        "185.220.101.1", "185.220.101.2", "185.220.101.3", "185.220.101.4",
        "185.220.101.5", "185.220.101.6", "185.220.101.7", "185.220.101.8",
        "185.220.101.9", "185.220.101.10", "185.220.101.11", "185.220.101.12",
        "185.220.101.13", "185.220.101.14", "185.220.101.15", "185.220.101.16",
        "185.220.101.17", "185.220.101.18", "185.220.101.19", "185.220.101.20",
        "185.220.101.21", "185.220.101.22", "185.220.101.23", "185.220.101.24",
        "185.220.101.25", "185.220.101.26", "185.220.101.27", "185.220.101.28",
        "185.220.101.29", "185.220.101.30", "185.220.101.31", "185.220.101.32",
        "185.220.101.33", "185.220.101.34", "185.220.101.35", "185.220.101.36",
        "185.220.101.37", "185.220.101.38", "185.220.101.39", "185.220.101.40",
        "185.220.101.41", "185.220.101.42", "185.220.101.43", "185.220.101.44",
        "185.220.101.45", "185.220.101.46", "185.220.101.47", "185.220.101.48",
        "185.220.100.240", "185.220.100.241", "185.220.100.242", "185.220.100.243",
        "185.220.100.244", "23.227.38.1", "23.227.38.32", "23.227.38.65",
        "23.227.38.74", "91.108.4.1", "91.108.4.2", "91.108.4.3",
        "91.108.4.4", "149.154.160.1", "149.154.160.2", "149.154.160.3",
        "5.188.86.1", "5.188.86.2", "5.188.86.172", "5.188.86.173",
        "195.123.240.1", "195.123.240.168", "78.47.139.1", "78.47.139.102",
        "78.47.139.103", "209.126.123.1", "209.126.123.153", "164.68.99.1",
        "164.68.99.3", "164.68.99.4", "185.234.218.1", "185.234.218.137",
        "185.159.82.1", "185.159.82.168", "176.111.174.1", "176.111.174.218",
        "185.161.208.1", "185.161.208.2", "194.165.16.1", "194.165.16.76",
        "91.219.236.1", "91.219.236.218", "192.3.141.1", "192.3.141.219"
    )

    private const val PREFS = "shield_prefs"
    private const val KEY_BLOCKED_IPS = "blocked_ips"

    private val blockedIps: MutableSet<String> = ConcurrentHashMap.newKeySet()
    @Volatile private var blockedLoaded = false

    fun isSuspiciousIp(ip: String): Boolean = ip in KNOWN_BAD_IPS

    fun isSuspiciousHour(hour: Int): Boolean = hour in 0..4

    /** Loads the persisted user blocklist once per process. */
    fun loadBlockedIps(context: Context) {
        if (blockedLoaded) return
        try {
            val saved = context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getStringSet(KEY_BLOCKED_IPS, emptySet()) ?: emptySet()
            blockedIps.addAll(saved)
            blockedLoaded = true
        } catch (e: Exception) { /* keep in-memory set */ }
    }

    fun isBlockedIp(ip: String): Boolean = ip in blockedIps

    fun blockIp(context: Context, ip: String) {
        loadBlockedIps(context)
        blockedIps.add(ip)
        try {
            context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putStringSet(KEY_BLOCKED_IPS, HashSet(blockedIps))
                .apply()
        } catch (e: Exception) { /* best effort */ }
    }
}
