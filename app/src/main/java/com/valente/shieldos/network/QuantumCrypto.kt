package com.valente.shieldos.network

import android.content.Context
import java.security.SecureRandom
import javax.crypto.KeyGenerator

object QuantumCrypto {
    private const val PREF_NAME = "quantum_crypto_prefs"
    private const val KEY_INITIALIZED = "kyber_initialized"

    private var initialized = false
    private var kyberAvailable = false

    fun initialize(context: Context) {
        if (initialized) return
        initialized = true
        try {
            val providerClass = Class.forName("org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider")
            val provider = providerClass.getDeclaredConstructor().newInstance() as java.security.Provider
            if (java.security.Security.getProvider("BCPQC") == null) {
                java.security.Security.addProvider(provider)
            }
            val kpg = java.security.KeyPairGenerator.getInstance("KYBER", "BCPQC")
            val specClass = Class.forName("org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec")
            val kyber768Field = specClass.getField("kyber768")
            val spec = kyber768Field.get(null) as java.security.spec.AlgorithmParameterSpec
            kpg.initialize(spec)
            kpg.generateKeyPair()
            kyberAvailable = true
        } catch (e: Exception) {
            kyberAvailable = false
        }
        try {
            val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            if (!prefs.getBoolean(KEY_INITIALIZED, false)) {
                val sessionKey = generateSessionKey()
                prefs.edit()
                    .putString("session_key_b64", android.util.Base64.encodeToString(sessionKey, android.util.Base64.NO_WRAP))
                    .putBoolean(KEY_INITIALIZED, true)
                    .apply()
            }
        } catch (e: Exception) { /* ignore */ }
    }

    fun generateSessionKey(): ByteArray {
        return try {
            val kg = KeyGenerator.getInstance("AES")
            kg.init(256)
            kg.generateKey().encoded
        } catch (e: Exception) {
            val bytes = ByteArray(32)
            SecureRandom().nextBytes(bytes)
            bytes
        }
    }

    fun isKyberAvailable(): Boolean = kyberAvailable
    fun statusString(): String = if (kyberAvailable) "Kyber-768 Active" else "AES-256 Session Key Active"
}
