package com.valente.shieldos.service

import android.content.Context
import android.util.Log
import androidx.preference.PreferenceManager
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.valente.shieldos.core.GrapheneOSDetector
import kotlinx.coroutines.tasks.await
import java.security.SecureRandom

/**
 * v7.0.0 — Play Integrity Attestation
 *
 * Requests a Play Integrity token on app launch and checks:
 *   - MEETS_DEVICE_INTEGRITY   → hardware-backed security (no rooting)
 *   - MEETS_BASIC_INTEGRITY    → software integrity (not modified system)
 *
 * On GrapheneOS: skipped (uses Google servers → privacy concern).
 * Pref key: "integrity_check_enabled" (default: true)
 */
object IntegrityChecker {

    private const val TAG = "IntegrityChecker"
    const val PREF_ENABLED = "integrity_check_enabled"

    sealed class IntegrityResult {
        object Skipped : IntegrityResult()
        data class Passed(val deviceIntegrity: Boolean, val basicIntegrity: Boolean) : IntegrityResult()
        data class Failed(val reason: String) : IntegrityResult()
        data class Error(val message: String) : IntegrityResult()
    }

    /**
     * Run the integrity check.  Call from a coroutine (suspending).
     * Returns a sealed result — callers decide how to surface it in the UI.
     */
    suspend fun check(context: Context): IntegrityResult {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        val enabled = prefs.getBoolean(PREF_ENABLED, true)

        if (!enabled) return IntegrityResult.Skipped

        // Skip on GrapheneOS — it has no GMS; integrity check would fail and alarm is false-positive
        if (GrapheneOSDetector.detect(context)) {
            Log.i(TAG, "GrapheneOS detected — integrity check skipped (privacy mode)")
            return IntegrityResult.Skipped
        }

        return try {
            val nonce = generateNonce()
            val integrityManager = IntegrityManagerFactory.create(context)
            val tokenResponse = integrityManager
                .requestIntegrityToken(
                    IntegrityTokenRequest.builder()
                        .setNonce(nonce)
                        .build()
                )
                .await()

            // The token is a JWT — in a production app it should be sent to your server
            // for verification via Google's Play Integrity API server-side endpoint.
            // Here we do client-side parsing for local display (token = header.payload.sig)
            val token = tokenResponse.token()
            val verdictJson = decodePayload(token)

            val deviceIntegrity = verdictJson.contains("MEETS_DEVICE_INTEGRITY")
            val basicIntegrity = verdictJson.contains("MEETS_BASIC_INTEGRITY")

            if (!deviceIntegrity || !basicIntegrity) {
                IntegrityResult.Failed(
                    reason = buildString {
                        if (!deviceIntegrity) append("MEETS_DEVICE_INTEGRITY check failed. ")
                        if (!basicIntegrity) append("MEETS_BASIC_INTEGRITY check failed.")
                    }.trim()
                )
            } else {
                IntegrityResult.Passed(deviceIntegrity = true, basicIntegrity = true)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Integrity check error: ${e.message}")
            IntegrityResult.Error(e.message ?: "Unknown error")
        }
    }

    /** Generate a URL-safe base64 nonce (at least 16 bytes, recommended 32). */
    private fun generateNonce(): String {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        return android.util.Base64.encodeToString(bytes, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP)
    }

    /**
     * Decode the JWT payload (middle segment) from the integrity token.
     * This is NOT a full JWT verification — just for local display.
     * Production use: send token to your backend and verify server-side.
     */
    private fun decodePayload(token: String): String {
        return try {
            val parts = token.split(".")
            if (parts.size < 2) return ""
            val payloadBytes = android.util.Base64.decode(
                parts[1], android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
            )
            String(payloadBytes, Charsets.UTF_8)
        } catch (e: Exception) { "" }
    }

    // ── v9.0.0: StrongBox Attestation Drift Detector ────────────────────────

    private const val ATTEST_KEY_ALIAS = "templar_attest_key"

    /**
     * Generates a fresh attested EC key and checks that (a) the keystore returns a real
     * attestation certificate chain and (b) the key lives in StrongBox. Never throws.
     */
    fun checkStrongBoxAttestation(context: Context): List<com.valente.shieldos.model.Threat> {
        val threats = mutableListOf<com.valente.shieldos.model.Threat>()
        var strongBoxBacked = false
        var chainLength = 0
        var failure: String? = null

        try {
            val keyStore = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

            fun generate(strongBox: Boolean) {
                try { keyStore.deleteEntry(ATTEST_KEY_ALIAS) } catch (e: Exception) { /* no previous key */ }
                val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
                val builder = android.security.keystore.KeyGenParameterSpec.Builder(
                    ATTEST_KEY_ALIAS, android.security.keystore.KeyProperties.PURPOSE_SIGN
                )
                    .setDigests(android.security.keystore.KeyProperties.DIGEST_SHA256)
                    .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
                    .setAttestationChallenge(challenge)
                if (strongBox && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                    builder.setIsStrongBoxBacked(true)
                }
                val kpg = java.security.KeyPairGenerator.getInstance(
                    android.security.keystore.KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
                )
                kpg.initialize(builder.build())
                kpg.generateKeyPair()
            }

            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                strongBoxBacked = try {
                    generate(strongBox = true)
                    true
                } catch (e: Exception) {
                    // StrongBoxUnavailableException (or a vendor-specific failure) — fall back to TEE
                    Log.i(TAG, "StrongBox key generation unavailable: ${e.javaClass.simpleName}")
                    false
                }
            }
            if (!strongBoxBacked) generate(strongBox = false)

            chainLength = keyStore.getCertificateChain(ATTEST_KEY_ALIAS)?.size ?: 0
            try { keyStore.deleteEntry(ATTEST_KEY_ALIAS) } catch (e: Exception) { /* best effort */ }
        } catch (e: Exception) {
            Log.w(TAG, "Key attestation failed: ${e.message}")
            failure = e.javaClass.simpleName
        }

        if (failure != null || chainLength < 2) {
            threats += com.valente.shieldos.model.Threat(
                packageName = context.packageName,
                appName = "Key Attestation",
                severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                title = "Key attestation unavailable: keystore is using a software fallback",
                explanation = (if (failure != null) "Generating an attested key failed ($failure)."
                    else "The keystore returned a certificate chain of length $chainLength instead of a hardware attestation chain.") +
                    " Hardware-backed key attestation is missing or has been disabled, which happens on emulators, rooted devices and devices with a tampered or wiped keymaster.",
                recommendedAction = "If this device previously passed attestation, treat it as tampered: reflash the official firmware and re-lock the bootloader."
            )
        } else if (!strongBoxBacked) {
            threats += com.valente.shieldos.model.Threat(
                packageName = context.packageName,
                appName = "Key Attestation",
                severity = com.valente.shieldos.model.ThreatSeverity.HIGH,
                title = "Keys are not StrongBox-backed",
                explanation = "An attested key could not be created inside a StrongBox secure element; the keystore fell back to the TEE. Either this device has no StrongBox hardware, or StrongBox has become unavailable. Keys in the TEE are more exposed to kernel and side-channel attacks than keys in a dedicated secure chip.",
                recommendedAction = "If this device is advertised with a secure element (e.g. Titan M, Knox Vault) and this alert is new, install pending security updates and rescan; otherwise this is a hardware limitation."
            )
        }
        return threats
    }
}
