package com.valente.shieldos.network

import java.net.InetSocketAddress
import java.net.Socket

object ShadowsocksClient {
    fun testConnection(server: ShadowsocksServer, timeoutMs: Int = 3000): Boolean {
        return try {
            val socket = Socket()
            socket.connect(InetSocketAddress(server.host, server.port), timeoutMs)
            socket.close()
            true
        } catch (e: Exception) { false }
    }

    fun findWorkingServer(): ShadowsocksServer? {
        for (server in ShadowsocksServers.SERVERS) {
            if (testConnection(server)) return server
        }
        return null
    }
}
