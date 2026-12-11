package com.valente.shieldos.ui.signatures

import android.content.ContentValues
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.databinding.ActivitySignatureImportBinding
import com.valente.shieldos.db.SignatureEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Import threat signatures from a JSON file or an HTTPS URL, and export the
 * current signature set. Format: [{packageName, malwareName, family, severityLevel}]
 */
class SignatureImportActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySignatureImportBinding

    private val filePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) importFromFile(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySignatureImportBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.btnPickFile.setOnClickListener {
            try {
                filePicker.launch(arrayOf("application/json", "text/plain", "application/octet-stream"))
            } catch (e: Exception) {
                showStatus("No file picker available on this device", error = true)
            }
        }
        binding.btnImportUrl.setOnClickListener {
            importFromUrl(binding.etSignatureUrl.text?.toString()?.trim().orEmpty())
        }
        binding.btnExport.setOnClickListener { exportSignatures() }
    }

    private fun importFromFile(uri: Uri) {
        runTask("Importing…") {
            val text = contentResolver.openInputStream(uri)?.use { readLimited(it) }
                ?: throw IllegalStateException("Could not open file")
            val count = importJson(text)
            "✓ Imported $count signature(s) from file"
        }
    }

    private fun importFromUrl(url: String) {
        if (!url.startsWith("https://", ignoreCase = true)) {
            showStatus("Enter an https:// URL", error = true)
            return
        }
        runTask("Downloading…") {
            val conn = URL(url).openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = 15_000
                conn.readTimeout = 15_000
                conn.instanceFollowRedirects = true
                val code = conn.responseCode
                if (code !in 200..299) throw IllegalStateException("Server returned HTTP $code")
                val text = conn.inputStream.use { readLimited(it) }
                val count = importJson(text)
                "✓ Imported $count signature(s) from URL"
            } finally {
                conn.disconnect()
            }
        }
    }

    private fun exportSignatures() {
        runTask("Exporting…") {
            val signatures = signatureDao().getAllSignaturesOnce()
            val array = JSONArray()
            signatures.forEach { s ->
                array.put(
                    JSONObject()
                        .put("packageName", s.packageName)
                        .put("malwareName", s.malwareName)
                        .put("family", s.family)
                        .put("severityLevel", s.severityLevel)
                )
            }
            val fileName = "templar_signatures_${System.currentTimeMillis()}.json"
            val location = writeToDownloads(fileName, array.toString(2))
            "✓ Exported ${signatures.size} signature(s) to $location"
        }
    }

    /** Parses and stores signatures; returns how many were inserted. */
    private suspend fun importJson(text: String): Int {
        val array = JSONArray(text.trim().removePrefix("﻿"))
        val entities = mutableListOf<SignatureEntity>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            val pkg = obj.optString("packageName").trim()
            // Package names only: letters, digits, '_' and '.'
            if (pkg.isEmpty() || pkg.length > 255 || !PACKAGE_REGEX.matches(pkg)) continue
            entities += SignatureEntity(
                packageName = pkg,
                malwareName = obj.optString("malwareName", "Unknown").take(200).ifBlank { "Unknown" },
                family = obj.optString("family", "Unknown").take(200).ifBlank { "Unknown" },
                severityLevel = obj.optInt("severityLevel", 2).coerceIn(1, 4)
            )
        }
        if (entities.isEmpty()) throw IllegalStateException("No valid signatures found")
        signatureDao().insertAll(entities)
        return entities.size
    }

    private fun writeToDownloads(fileName: String, content: String): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                put(MediaStore.Downloads.MIME_TYPE, "application/json")
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            }
            val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw IllegalStateException("Could not create file in Downloads")
            contentResolver.openOutputStream(uri)?.use { it.write(content.toByteArray()) }
                ?: throw IllegalStateException("Could not write file")
            return "Downloads/$fileName"
        }
        // Android 8–9: public Downloads needs WRITE_EXTERNAL_STORAGE; fall back to app storage
        return try {
            @Suppress("DEPRECATION")
            val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            dir.mkdirs()
            File(dir, fileName).apply { writeText(content) }.absolutePath
        } catch (e: Exception) {
            val dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: filesDir
            File(dir, fileName).apply { writeText(content) }.absolutePath
        }
    }

    private fun readLimited(input: InputStream): String {
        val out = java.io.ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        while (true) {
            val n = input.read(chunk)
            if (n < 0) break
            out.write(chunk, 0, n)
            if (out.size() > MAX_BYTES) throw IllegalStateException("File too large (max 5 MB)")
        }
        return out.toString("UTF-8")
    }

    private fun signatureDao() = (application as ShieldOSApplication).database.signatureDao()

    private fun runTask(progress: String, block: suspend () -> String) {
        showStatus(progress, error = false)
        setButtonsEnabled(false)
        lifecycleScope.launch {
            val (message, failed) = withContext(Dispatchers.IO) {
                try {
                    block() to false
                } catch (e: org.json.JSONException) {
                    "✗ Invalid JSON: expected an array of signatures" to true
                } catch (e: Exception) {
                    "✗ ${e.message ?: e.javaClass.simpleName}" to true
                }
            }
            showStatus(message, failed)
            setButtonsEnabled(true)
        }
    }

    private fun setButtonsEnabled(enabled: Boolean) {
        binding.btnPickFile.isEnabled = enabled
        binding.btnImportUrl.isEnabled = enabled
        binding.btnExport.isEnabled = enabled
    }

    private fun showStatus(message: String, error: Boolean) {
        binding.tvImportStatus.text = message
        binding.tvImportStatus.setTextColor(if (error) 0xFFFF3B30.toInt() else 0xFF34C759.toInt())
    }

    private companion object {
        const val MAX_BYTES = 5 * 1024 * 1024
        val PACKAGE_REGEX = Regex("^[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)*$")
    }
}
