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
import com.valente.shieldos.databinding.FragmentThreatHistoryBinding
import kotlinx.coroutines.launch

/**
 * Lists acknowledged (dismissed) threats and lets the user restore them to the dashboard.
 */
class ThreatHistoryFragment : Fragment() {

    private var _binding: FragmentThreatHistoryBinding? = null
    private val binding get() = _binding!!

    // Fragment-scoped instance; data is shared through the single app-level repository
    private val viewModel: DashboardViewModel by viewModels()
    private lateinit var historyAdapter: ThreatHistoryAdapter

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        _binding = FragmentThreatHistoryBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        historyAdapter = ThreatHistoryAdapter { threat ->
            viewModel.restoreThreat(threat.id)
        }
        binding.rvHistory.apply {
            layoutManager = LinearLayoutManager(requireContext())
            adapter = historyAdapter
        }

        viewLifecycleOwner.lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.acknowledgedThreats.collect { threats ->
                    historyAdapter.submitList(threats)
                    binding.tvEmptyHistory.visibility =
                        if (threats.isEmpty()) View.VISIBLE else View.GONE
                    binding.rvHistory.visibility =
                        if (threats.isEmpty()) View.GONE else View.VISIBLE
                }
            }
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
