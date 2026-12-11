package com.valente.shieldos.ui.dashboard

import android.content.res.ColorStateList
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
    }

    private fun setupRecyclerView() {
        threatAdapter = ThreatAdapter { threat ->
            // Adapter fades the card out first, then invokes this callback
            viewModel.acknowledgeThreat(threat.id)
        }
        binding.rvThreats.apply {
            layoutManager = LinearLayoutManager(requireContext())
            adapter = threatAdapter
        }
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

    private companion object {
        const val COLOR_GOLD = 0xFFC9A84C.toInt()
        const val COLOR_THREAT = 0xFFFF3B30.toInt()
    }
}
