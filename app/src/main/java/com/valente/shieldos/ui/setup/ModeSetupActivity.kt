package com.valente.shieldos.ui.setup

import android.content.Intent
import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import com.valente.shieldos.MainActivity
import com.valente.shieldos.core.AppMode
import com.valente.shieldos.core.GrapheneOSDetector
import com.valente.shieldos.core.ModeManager
import com.valente.shieldos.databinding.ActivityModeSetupBinding
import com.valente.shieldos.service.ScanWorker

class ModeSetupActivity : AppCompatActivity() {

    private lateinit var binding: ActivityModeSetupBinding
    private lateinit var modeManager: ModeManager
    private var selectedMode: AppMode? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityModeSetupBinding.inflate(layoutInflater)
        setContentView(binding.root)

        modeManager = ModeManager(this)

        // Auto-detect GrapheneOS
        val detected = GrapheneOSDetector.detect(this)
        if (detected) {
            binding.tvAutoDetect.visibility = View.VISIBLE
            binding.tvAutoDetect.text = "GrapheneOS detected — GrapheneOS Mode recommended"
        }

        binding.cardStandard.setOnClickListener {
            selectMode(AppMode.STANDARD)
        }
        binding.cardGraphene.setOnClickListener {
            selectMode(AppMode.GRAPHENE_OS)
        }
        binding.btnContinue.setOnClickListener {
            val mode = selectedMode ?: return@setOnClickListener
            modeManager.setMode(mode)
            ScanWorker.schedule(this)
            startActivity(Intent(this, MainActivity::class.java))
            finish()
        }

        // Pre-select if auto-detected
        if (detected) selectMode(AppMode.GRAPHENE_OS)
    }

    private fun selectMode(mode: AppMode) {
        selectedMode = mode
        binding.cardStandard.strokeWidth = if (mode == AppMode.STANDARD) 6 else 0
        binding.cardGraphene.strokeWidth = if (mode == AppMode.GRAPHENE_OS) 6 else 0
        binding.btnContinue.isEnabled = true
    }
}
