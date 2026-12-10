package com.valente.shieldos.ui.dashboard

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import androidx.fragment.app.viewModels
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.snackbar.Snackbar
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
        binding.tvModeBadge.text = mode.displayName
        if (mode == AppMode.GRAPHENE_OS) {
            binding.tvModeBadge.setBackgroundColor(0xFF1B5E20.toInt())
        }
    }

    private fun setupRecyclerView() {
        threatAdapter = ThreatAdapter { threat ->
            viewModel.acknowledgeById(threat.id)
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
    }

    private fun observeViewModel() {
        viewLifecycleOwner.lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    viewModel.activeThreats.collect { threats ->
                        threatAdapter.submitList(threats)
                        binding.tvNoThreats.visibility =
                            if (threats.isEmpty()) View.VISIBLE else View.GONE
                        binding.rvThreats.visibility =
                            if (threats.isEmpty()) View.GONE else View.VISIBLE
                    }
                }
                launch {
                    viewModel.activeThreatCount.collect { count ->
                        binding.tvThreatCount.text = "$count active threat(s)"
                        binding.tvThreatCount.setTextColor(
                            if (count > 0) 0xFFB00020.toInt() else 0xFF388E3C.toInt()
                        )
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
}
