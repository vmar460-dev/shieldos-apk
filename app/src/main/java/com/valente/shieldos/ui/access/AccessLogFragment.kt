package com.valente.shieldos.ui.access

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
import com.valente.shieldos.databinding.FragmentAccessLogBinding
import kotlinx.coroutines.launch

class AccessLogFragment : Fragment() {

    private var _binding: FragmentAccessLogBinding? = null
    private val binding get() = _binding!!

    private val viewModel: AccessLogViewModel by viewModels()
    private val adapter = AccessLogAdapter()

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        _binding = FragmentAccessLogBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        binding.rvAccessLog.layoutManager = LinearLayoutManager(requireContext())
        binding.rvAccessLog.adapter = adapter

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.accessLogs.collect { adapter.submitList(it) }
            }
        }
        viewModel.loadAccessLogs(requireContext())
    }

    override fun onDestroyView() {
        binding.rvAccessLog.adapter = null
        super.onDestroyView()
        _binding = null
    }
}
