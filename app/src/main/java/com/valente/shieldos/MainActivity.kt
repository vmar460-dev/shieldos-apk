package com.valente.shieldos

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.WindowCompat
import androidx.navigation.NavController
import androidx.navigation.fragment.NavHostFragment
import androidx.navigation.ui.AppBarConfiguration
import androidx.navigation.ui.setupActionBarWithNavController
import androidx.navigation.ui.setupWithNavController
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.valente.shieldos.core.ModeManager
import com.valente.shieldos.databinding.ActivityMainBinding
import com.valente.shieldos.service.ShieldService
import com.valente.shieldos.ui.settings.SettingsActivity
import com.valente.shieldos.ui.setup.ModeSetupActivity
import com.valente.shieldos.ui.setup.OnboardingActivity

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var navController: NavController

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Keep content inside the system bars (no edge-to-edge)
        WindowCompat.setDecorFitsSystemWindows(window, true)

        val prefs = getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)

        // Show onboarding if not completed yet (first install)
        if (!prefs.getBoolean("onboarding_complete", false)) {
            startActivity(Intent(this, OnboardingActivity::class.java))
            finish()
            return
        }

        // Show setup if mode not yet chosen (should not happen post-onboarding, but safety net)
        val modeManager = ModeManager(this)
        if (!modeManager.isModeSelected()) {
            startActivity(Intent(this, ModeSetupActivity::class.java))
            finish()
            return
        }

        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)

        val navHostFragment = supportFragmentManager
            .findFragmentById(R.id.nav_host_fragment) as NavHostFragment
        navController = navHostFragment.navController

        val bottomNav: BottomNavigationView = binding.bottomNavigation
        val appBarConfiguration = AppBarConfiguration(
            setOf(
                R.id.dashboardFragment, R.id.appListFragment,
                R.id.networkFragment, R.id.accessLogFragment,
                R.id.vpnDashboardFragment
            )
        )
        setupActionBarWithNavController(navController, appBarConfiguration)
        bottomNav.setupWithNavController(navController)

        // Start foreground protection service
        ShieldService.start(this)
    }

    override fun onSupportNavigateUp(): Boolean =
        navController.navigateUp() || super.onSupportNavigateUp()

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.main_menu, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.action_settings -> {
                startActivity(Intent(this, SettingsActivity::class.java))
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }
}
