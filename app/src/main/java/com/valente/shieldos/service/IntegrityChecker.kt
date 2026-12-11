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
}
