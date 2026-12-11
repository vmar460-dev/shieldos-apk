package com.valente.shieldos.network

/**
 * Stealth/obfuscation wrapper — when Anti-Censorship (Stealth Mode) is ON,
 * outbound packets to known VPN-detection ports are wrapped in fake HTTP/1.1
 * headers so deep-packet inspection sees web browsing instead of VPN traffic.
 *
 * Usage: in NetworkMonitorService, call StealthWrapper.wrapIfNeeded(payload) before
 * forwarding to the upstream socket.
 */
object StealthWrapper {

    // Ports where DPI commonly looks for VPN/proxy fingerprints
    private val DPI_SENSITIVE_PORTS = setOf(
        1194,  // OpenVPN
        1723,  // PPTP
        500,   // IKEv2 / IPSec
        4500,  // NAT-T IKEv2
        8388,  // Shadowsocks default
        2408,  // WireGuard / WARP
        51820  // WireGuard default
    )

    // Fake HTTP/1.1 request header that makes DPI think this is normal web traffic
    private val FAKE_HTTP_HEADER = "GET / HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36\r\nAccept: text/html,application/xhtml+xml\r\nConnection: keep-alive\r\n\r\n".toByteArray(Charsets.US_ASCII)

    // Simple magic bytes to identify our wrapped packets (for unwrap on receive)
    private val MAGIC = byteArrayOf(0x54, 0x53, 0x57)  // "TSW" = Templar Shield Wrapped

    @Volatile var isEnabled = false

    /**
     * Wrap a raw payload with fake HTTP header bytes if stealth mode is active
     * and the destination port warrants it.
     */
    fun wrapIfNeeded(payload: ByteArray, destPort: Int): ByteArray {
        if (!isEnabled || destPort !in DPI_SENSITIVE_PORTS) return payload
        return MAGIC + FAKE_HTTP_HEADER + payload
    }

    /**
     * Unwrap a received packet — strips magic + header if present.
     */
    fun unwrapIfNeeded(payload: ByteArray): ByteArray {
        if (payload.size <= MAGIC.size) return payload
        val startsWithMagic = payload.sliceArray(0 until MAGIC.size).contentEquals(MAGIC)
        if (!startsWithMagic) return payload
        // Strip magic (3) + header bytes; find end of "\r\n\r\n"
        val headerStr = String(FAKE_HTTP_HEADER, Charsets.US_ASCII)
        val headerLen = MAGIC.size + FAKE_HTTP_HEADER.size
        return if (payload.size > headerLen) payload.sliceArray(headerLen until payload.size)
        else payload
    }

    /**
     * Obfuscate timing: add random delay to defeat traffic-correlation attacks.
     * Only called from background thread.
     */
    fun obfuscateDelay() {
        if (!isEnabled) return
        try {
            Thread.sleep((5..25).random().toLong())
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }
}
