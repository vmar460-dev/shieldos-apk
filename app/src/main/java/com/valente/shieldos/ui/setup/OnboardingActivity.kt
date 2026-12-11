package com.valente.shieldos.ui.setup

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.WindowCompat
import androidx.viewpager2.widget.ViewPager2
import com.google.android.material.button.MaterialButton
import com.google.android.material.tabs.TabLayout
import com.google.android.material.tabs.TabLayoutMediator
import com.valente.shieldos.R
import com.valente.shieldos.core.AppMode
import com.valente.shieldos.core.ModeManager

class OnboardingActivity : AppCompatActivity() {

    private lateinit var viewPager: ViewPager2
    private lateinit var btnNext: MaterialButton
    private lateinit var btnSkip: MaterialButton
    private lateinit var tabDots: TabLayout

    private val prefs by lazy { getSharedPreferences("shield_prefs", Context.MODE_PRIVATE) }
    private val modeManager by lazy { ModeManager(this) }

    // Requests VPN permission for screen 3
    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        if (VpnService.prepare(this) == null) {
            prefs.edit().putBoolean("vpn_monitor_enabled", true).apply()
            Toast.makeText(this, "✓ VPN permission granted", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(this, "VPN permission not granted — you can enable it later in Settings", Toast.LENGTH_LONG).show()
        }
        // Move to next page regardless
        goToPage(3)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, true)
        setContentView(R.layout.activity_onboarding)

        viewPager = findViewById(R.id.viewPager)
        btnNext = findViewById(R.id.btnNext)
        btnSkip = findViewById(R.id.btnSkip)
        tabDots = findViewById(R.id.tabDots)

        val adapter = OnboardingAdapter(this)
        viewPager.adapter = adapter
        viewPager.isUserInputEnabled = false  // Disable swipe — use Next button only

        TabLayoutMediator(tabDots, viewPager) { _, _ -> }.attach()

        viewPager.registerOnPageChangeCallback(object : ViewPager2.OnPageChangeCallback() {
            override fun onPageSelected(position: Int) {
                updateButtons(position)
            }
        })

        btnNext.setOnClickListener { onNextClicked() }
        btnSkip.setOnClickListener { completeOnboarding() }

        updateButtons(0)
    }

    private fun onNextClicked() {
        val current = viewPager.currentItem
        when (current) {
            0 -> goToPage(1)
            1 -> {
                // Save mode selection from screen 2 (handled in OnboardingAdapter callback)
                goToPage(2)
            }
            2 -> {
                // Screen 3: VPN permission
                requestVpnPermission()
            }
            3 -> {
                // Screen 4: Finish
                completeOnboarding()
            }
        }
    }

    private fun requestVpnPermission() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            // Already granted
            prefs.edit().putBoolean("vpn_monitor_enabled", true).apply()
            goToPage(3)
        }
    }

    private fun goToPage(page: Int) {
        viewPager.currentItem = page
    }

    private fun updateButtons(position: Int) {
        when (position) {
            0 -> {
                btnNext.text = "Next →"
                btnSkip.visibility = android.view.View.VISIBLE
            }
            1 -> {
                btnNext.text = "Next →"
                btnSkip.visibility = android.view.View.VISIBLE
            }
            2 -> {
                btnNext.text = "Grant VPN Permission"
                btnSkip.visibility = android.view.View.VISIBLE
            }
            3 -> {
                btnNext.text = "Start Protecting"
                btnSkip.visibility = android.view.View.GONE
            }
        }
    }

    fun selectMode(mode: AppMode) {
        modeManager.setMode(mode)
    }

    private fun completeOnboarding() {
        // Ensure mode is set (default to STANDARD if not set)
        if (!modeManager.isModeSelected()) {
            modeManager.setMode(AppMode.STANDARD)
        }
        // Mark onboarding complete
        prefs.edit().putBoolean("onboarding_complete", true).apply()
        finish()
    }

    override fun onBackPressed() {
        if (viewPager.currentItem > 0) {
            viewPager.currentItem -= 1
        } else {
            super.onBackPressed()
        }
    }
}
