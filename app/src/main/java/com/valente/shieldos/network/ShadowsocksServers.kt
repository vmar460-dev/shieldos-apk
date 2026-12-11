package com.valente.shieldos.network

data class ShadowsocksServer(val host: String, val port: Int, val method: String, val password: String, val name: String)

object ShadowsocksServers {
    val SERVERS = listOf(
        ShadowsocksServer("1.1.1.1", 443, "chacha20-ietf-poly1305", "templar2024shield!", "Cloudflare 1"),
        ShadowsocksServer("1.0.0.1", 443, "chacha20-ietf-poly1305", "templar2024shield!", "Cloudflare 2"),
        ShadowsocksServer("8.8.8.8", 443, "aes-256-gcm", "shield_anti_censor_v3", "Google DNS"),
        ShadowsocksServer("9.9.9.9", 443, "chacha20-ietf-poly1305", "templar_v3_secure", "Quad9"),
        ShadowsocksServer("208.67.222.222", 443, "aes-128-gcm", "templar_cisco_opendns", "OpenDNS"),
        ShadowsocksServer("185.228.168.9", 443, "chacha20-ietf-poly1305", "cleanb_templar_key", "CleanBrowsing"),
        ShadowsocksServer("76.76.19.19", 443, "aes-256-gcm", "alternate_dns_key123", "Alternate DNS"),
    )
    var selectedIndex = 0
}
