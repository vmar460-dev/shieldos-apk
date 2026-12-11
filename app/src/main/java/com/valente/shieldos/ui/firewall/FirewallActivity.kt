package com.valente.shieldos.ui.firewall

import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.db.FirewallRuleEntity
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

class FirewallActivity : AppCompatActivity() {

    private lateinit var adapter: FirewallAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_firewall)

        val toolbar = findViewById<androidx.appcompat.widget.Toolbar>(R.id.toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        val dao = (applicationContext as ShieldOSApplication).database.firewallRuleDao()

        adapter = FirewallAdapter(
            onToggle = { rule, enabled ->
                lifecycleScope.launch { dao.setEnabled(rule.id, enabled) }
            },
            onDelete = { rule ->
                lifecycleScope.launch { dao.deleteById(rule.id) }
            }
        )

        val rv = findViewById<RecyclerView>(R.id.rvFirewallRules)
        rv.layoutManager = LinearLayoutManager(this)
        rv.adapter = adapter

        lifecycleScope.launch {
            dao.getAllRules().collectLatest { rules ->
                adapter.submitList(rules)
            }
        }

        // Add domain rule
        val etDomain = findViewById<EditText>(R.id.etDomain)
        val btnAddDomain = findViewById<Button>(R.id.btnAddDomain)
        btnAddDomain.setOnClickListener {
            val domain = etDomain.text.toString().trim()
            if (domain.isBlank()) {
                Toast.makeText(this, "Enter a domain to block", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            lifecycleScope.launch {
                dao.insert(FirewallRuleEntity(domain = domain, ruleType = "DOMAIN"))
                etDomain.text.clear()
                Toast.makeText(this@FirewallActivity, "Domain blocked: $domain", Toast.LENGTH_SHORT).show()
            }
        }

        // Category checkboxes
        val categories = listOf(
            R.id.cbSocial to "SOCIAL",
            R.id.cbAds to "ADS",
            R.id.cbTracking to "TRACKING",
            R.id.cbNews to "NEWS",
            R.id.cbGaming to "GAMING"
        )
        categories.forEach { (id, cat) ->
            val cb = findViewById<CheckBox>(id)
            cb.setOnCheckedChangeListener { _, checked ->
                lifecycleScope.launch {
                    if (checked) {
                        dao.insert(FirewallRuleEntity(category = cat, ruleType = "CATEGORY"))
                        Toast.makeText(this@FirewallActivity, "$cat category blocked", Toast.LENGTH_SHORT).show()
                    } else {
                        // Find and delete category rule
                        val rules = dao.getActiveRules()
                        rules.filter { it.ruleType == "CATEGORY" && it.category == cat }
                            .forEach { dao.delete(it) }
                    }
                }
            }
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        onBackPressedDispatcher.onBackPressed(); return true
    }
}
