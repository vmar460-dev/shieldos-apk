package com.valente.shieldos.network

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Singleton that records and analyzes VPN-intercepted connection data.
 * Thread-safe, operates entirely in-process.
 */
object VpnMonitor {

    data class ConnectionRecord(
        val destIp: String,
        val protocol: Int,          // 6=TCP, 17=UDP
        val timestamp: Long = System.currentTimeMillis()
    )

    private val connectionLog = CopyOnWriteArrayList<ConnectionRecord>()
    private val ipFrequency = ConcurrentHashMap<String, Int>()

    // IPs that look suspicious (e.g., known C2 ranges — placeholder)
    private val suspiciousRanges = listOf(
        "185.220.",   // Tor exit nodes range
        "194.165.",   // Common malware C2
        "45.142.",    // Known botnet range
        "91.108."     // Telegram (flag unusual if non-Telegram app contacts it)
    )

    fun recordConnection(destIp: String, protocol: Int) {
        connectionLog.add(ConnectionRecord(destIp, protocol))
        ipFrequency.merge(destIp, 1, Int::plus)

        // Keep log bounded
        if (connectionLog.size > 10_000) {
            connectionLog.removeAt(0)
        }
    }

    fun getRecentConnections(limit: Int = 100): List<ConnectionRecord> =
        connectionLog.takeLast(limit)

    fun getSuspiciousConnections(): List<ConnectionRecord> =
        connectionLog.filter { rec ->
            suspiciousRanges.any { range -> rec.destIp.startsWith(range) }
        }

    fun getTopDestinations(limit: Int = 20): List<Pair<String, Int>> =
        ipFrequency.entries
            .sortedByDescending { it.value }
            .take(limit)
            .map { Pair(it.key, it.value) }

    fun clearLog() {
        connectionLog.clear()
        ipFrequency.clear()
    }
}
