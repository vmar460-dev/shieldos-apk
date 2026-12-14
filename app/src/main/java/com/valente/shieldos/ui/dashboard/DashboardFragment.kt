package com.valente.shieldos.ui.dashboard

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.VpnService
import android.os.Build
import android.telephony.SmsManager
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import com.valente.shieldos.ShieldDeviceAdminReceiver
import com.valente.shieldos.detection.BehaviorBaseline
import com.valente.shieldos.network.NetworkMonitorService
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import androidx.fragment.app.viewModels
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.navigation.fragment.findNavController
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.snackbar.Snackbar
import com.valente.shieldos.R
import com.valente.shieldos.core.AppMode
import com.valente.shieldos.databinding.FragmentDashboardBinding
import kotlinx.coroutines.launch

class DashboardFragment : Fragment() {

    private var _binding: FragmentDashboardBinding? = null
    private val binding get() = _binding!!

    private val viewModel: DashboardViewModel by viewModels()
    private lateinit var threatAdapter: ThreatAdapter

    // Asked for only when panic mode needs to text the panic contact
    private val smsPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (_binding == null) return@registerForActivityResult
            val sent = granted && sendPanicSms()
            Snackbar.make(
                binding.root,
                if (sent) "🚨 Panic SMS sent" else "Panic SMS not sent — SMS permission is required",
                Snackbar.LENGTH_LONG
            ).show()
        }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        _binding = FragmentDashboardBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        setupRecyclerView()
        setupButtons()
        observeViewModel()

        // Show current mode badge
        val mode = viewModel.currentMode
        binding.tvModeBadge.text = when (mode) {
            AppMode.STANDARD -> "Standard Guard"
            AppMode.GRAPHENE_OS -> "Hardened Guard"
        }
        binding.tvNoThreats.text = "✓ Your device is clean\nNo active threats detected"

        // Behaviour-baseline learning banner
        try {
            if (BehaviorBaseline.isLearningMode(requireContext())) {
                val days = BehaviorBaseline.getDaysRemaining(requireContext())
                binding.tvLearningMode.text = getString(R.string.learning_mode_banner, days)
                binding.cardLearningMode.visibility = View.VISIBLE
            } else {
                binding.cardLearningMode.visibility = View.GONE
            }
        } catch (e: Exception) {
            binding.cardLearningMode.visibility = View.GONE
        }
    }

    private fun setupRecyclerView() {
        threatAdapter = ThreatAdapter(
            onAcknowledge = { threat ->
                // Single threat dismissed
                viewModel.acknowledgeThreat(threat.id)
            },
            onAcknowledgeAll = { threat ->
                // Dismiss every active threat from this app — never shows again
                viewModel.acknowledgeByPackage(threat.packageName)
            }
        )
        binding.rvThreats.apply {
            layoutManager = LinearLayoutManager(requireContext())
            adapter = threatAdapter
        }
        binding.rvThreats.itemAnimator = androidx.recyclerview.widget.DefaultItemAnimator()
    }

    private fun setupButtons() {
        binding.btnScanNow.setOnClickListener {
            viewModel.runManualScan()
        }
        binding.btnAcknowledgeAll.setOnClickListener {
            viewModel.acknowledgeAll()
        }
        binding.btnClearHistory.setOnClickListener {
            viewModel.clearAcknowledged()
        }
        binding.btnExportReport.setOnClickListener {
            exportSecurityReport()
        }
        binding.btnViewTimeline.setOnClickListener {
            try {
                val nav = findNavController()
                if (nav.currentDestination?.id == R.id.dashboardFragment) {
                    nav.navigate(R.id.timelineFragment)
                }
            } catch (e: Exception) {
                // Not attached to a NavHost / already navigating — ignore
            }
        }
        // Long-press so it can't be triggered by an accidental tap
        binding.btnPanic.setOnClickListener {
            Snackbar.make(binding.root, "Press and hold to activate panic mode", Snackbar.LENGTH_SHORT).show()
        }
        binding.btnPanic.setOnLongClickListener {
            try {
                android.app.AlertDialog.Builder(requireContext())
                    .setTitle("🚨 Activate Panic Mode?")
                    .setMessage("This will start the network monitor, attempt to lock the screen if Device Admin is enabled, and send an SMS to your panic contact.")
                    .setPositiveButton("ACTIVATE") { _, _ ->
                        if (_binding != null) activatePanicMode()
                    }
                    .setNegativeButton("Cancel", null)
                    .show()
            } catch (e: Exception) {
                activatePanicMode()
            }
            true
        }
        binding.btnViewHistory.setOnClickListener {
            try {
                val nav = findNavController()
                if (nav.currentDestination?.id == R.id.dashboardFragment) {
                    nav.navigate(R.id.threatHistoryFragment)
                }
            } catch (e: Exception) {
                // Not attached to a NavHost / already navigating — ignore
            }
        }
    }

    /**
     * Panic mode: start the network monitor, text the panic contact, lock the device.
     * Every step is independent and best-effort.
     */
    private fun activatePanicMode() {
        val ctx = context ?: return
        val notes = mutableListOf<String>()

        // 1. Network monitor (only if the user already granted VPN consent)
        try {
            if (VpnService.prepare(ctx) == null) {
                ctx.startService(
                    Intent(ctx, NetworkMonitorService::class.java).apply {
                        action = NetworkMonitorService.ACTION_START
                    }
                )
                notes += "network monitor on"
            } else {
                notes += "network monitor needs VPN consent (Settings)"
            }
        } catch (e: Exception) {
            notes += "network monitor unavailable"
        }

        // 2. SMS to the panic contact
        val contact = panicContact()
        when {
            contact.isEmpty() -> notes += "no panic contact set"
            !hasSmsPermission() -> {
                try {
                    smsPermissionLauncher.launch(Manifest.permission.SEND_SMS)
                } catch (e: Exception) {
                    notes += "SMS permission missing"
                }
            }
            sendPanicSms() -> notes += "SMS sent"
            else -> notes += "SMS failed"
        }

        Snackbar.make(
            binding.root,
            "🚨 PANIC MODE ACTIVE" + if (notes.isEmpty()) "" else " — " + notes.joinToString(", "),
            Snackbar.LENGTH_LONG
        ).show()

        // 3. Lock the screen (requires device admin, enabled from Settings)
        try {
            val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            if (dpm.isAdminActive(ComponentName(ctx, ShieldDeviceAdminReceiver::class.java))) {
                dpm.lockNow()
            }
        } catch (e: Exception) {
            // Not a device admin — nothing to lock
        }
    }

    private fun panicContact(): String = try {
        requireContext().getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
            .getString("panic_contact", "")?.trim().orEmpty()
    } catch (e: Exception) {
        ""
    }

    private fun hasSmsPermission(): Boolean = try {
        ContextCompat.checkSelfPermission(requireContext(), Manifest.permission.SEND_SMS) ==
            PackageManager.PERMISSION_GRANTED
    } catch (e: Exception) {
        false
    }

    @Suppress("DEPRECATION")
    private fun sendPanicSms(): Boolean = try {
        val contact = panicContact()
        if (contact.isEmpty()) {
            false
        } else {
            val sms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                requireContext().getSystemService(SmsManager::class.java)
            } else {
                SmsManager.getDefault()
            }
            sms.sendTextMessage(
                contact, null,
                "PANIC ALERT: Templar Shield panic mode was activated on this device.",
                null, null
            )
            true
        }
    } catch (e: Exception) {
        false
    }

    private fun observeViewModel() {
        viewLifecycleOwner.lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    viewModel.activeThreats.collect { threats ->
                        threatAdapter.submitList(threats)
                        val emptyVisibility = if (threats.isEmpty()) View.VISIBLE else View.GONE
                        binding.layoutEmptyState.visibility = emptyVisibility
                        binding.tvNoThreats.visibility = emptyVisibility
                        binding.rvThreats.visibility =
                            if (threats.isEmpty()) View.GONE else View.VISIBLE
                    }
                }
                launch {
                    viewModel.acknowledgedThreats.collect { dismissed ->
                        binding.btnViewHistory.text =
                            "${getString(R.string.view_history)} (${dismissed.size} dismissed)"
                    }
                }
                launch {
                    viewModel.activeThreatCount.collect { count ->
                        binding.tvThreatCount.text = "$count active threat(s)"
                        val statusColor = if (count > 0) COLOR_THREAT else COLOR_GOLD
                        binding.tvStatus.text = if (count > 0) "⚠ THREATS FOUND" else "✓ PROTECTED"
                        binding.tvStatus.setTextColor(statusColor)
                        binding.ivStatusIcon.imageTintList = ColorStateList.valueOf(statusColor)
                    }
                }
            }
        }

        viewModel.isScanning.observe(viewLifecycleOwner) { scanning ->
            binding.progressScan.visibility = if (scanning) View.VISIBLE else View.GONE
            binding.btnScanNow.isEnabled = !scanning
        }

        viewModel.scanMessage.observe(viewLifecycleOwner) { msg ->
            Snackbar.make(binding.root, msg, Snackbar.LENGTH_LONG).show()
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private fun exportSecurityReport() {
        viewLifecycleOwner.lifecycleScope.launch {
            try {
                val report = viewModel.generateReport()
                val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(android.content.Intent.EXTRA_SUBJECT, "Templar Shield Security Report")
                    putExtra(android.content.Intent.EXTRA_TEXT, report)
                }
                startActivity(android.content.Intent.createChooser(intent, "Share Security Report"))
            } catch (e: Exception) {
                if (_binding != null) {
                    Snackbar.make(binding.root, "Export failed: ${e.message}", Snackbar.LENGTH_LONG).show()
                }
            }
        }
    }

    private companion object {
        const val COLOR_GOLD = 0xFFC9A84C.toInt()
        const val COLOR_THREAT = 0xFFFF3B30.toInt()
    }
}
