package com.valente.shieldos.ui.backup

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.preference.PreferenceManager
import com.valente.shieldos.R
import com.valente.shieldos.crypto.MetadataScrubber
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class BackupActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_backup)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        title = "Backup & Restore"
        findViewById<Button>(R.id.btnExportBackup).setOnClickListener { exportBackup() }
        findViewById<Button>(R.id.btnImportBackup).setOnClickListener { importBackup() }
    }

    private fun exportBackup() {
        try {
            val prefs = PreferenceManager.getDefaultSharedPreferences(this)
            val map = prefs.all.mapValues { it.value.toString() }
            val json = JSONObject(map)
            val date = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val file = File(getExternalFilesDir(null), "templar_backup_$date.json")
            file.writeText(json.toString(2))
            // v10.0.0: Scrub metadata from exported backup file (normalize timestamp to epoch 0)
            MetadataScrubber.scrubFile(file)
            Toast.makeText(this, "Backup saved: ${file.name}", Toast.LENGTH_LONG).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Export failed: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun importBackup() {
        val intent = Intent(Intent.ACTION_GET_CONTENT).apply { type = "*/*" }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQUEST_IMPORT)
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_IMPORT && resultCode == Activity.RESULT_OK) {
            try {
                val uri = data?.data ?: return
                val text = contentResolver.openInputStream(uri)?.bufferedReader()?.readText() ?: return
                val json = JSONObject(text)
                val prefs = PreferenceManager.getDefaultSharedPreferences(this)
                val editor = prefs.edit()
                json.keys().forEach { key ->
                    when (val value = json.get(key).toString()) {
                        "true" -> editor.putBoolean(key, true)
                        "false" -> editor.putBoolean(key, false)
                        else -> value.toLongOrNull()?.let { editor.putLong(key, it) }
                            ?: value.toIntOrNull()?.let { editor.putInt(key, it) }
                            ?: editor.putString(key, value)
                    }
                }
                editor.apply()
                Toast.makeText(this, "Backup restored!", Toast.LENGTH_LONG).show()
            } catch (e: Exception) {
                Toast.makeText(this, "Import failed: ${e.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    override fun onSupportNavigateUp(): Boolean { onBackPressed(); return true }

    companion object { const val REQUEST_IMPORT = 100 }
}
