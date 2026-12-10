package com.valente.shieldos.ui.apps

import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.valente.shieldos.databinding.FragmentAppListBinding
import com.valente.shieldos.detection.PermissionAnalyzer
import com.valente.shieldos.model.AppInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppListFragment : Fragment() {

    private var _binding: FragmentAppListBinding? = null
    private val binding get() = _binding!!
    private lateinit var adapter: AppInfoAdapter
    private var allApps: List<AppInfo> = emptyList()

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        _binding = FragmentAppListBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        setupRecyclerView()
        setupSearch()
        loadApps()
    }

    private fun setupRecyclerView() {
        adapter = AppInfoAdapter()
        binding.rvApps.apply {
            layoutManager = LinearLayoutManager(requireContext())
            this.adapter = this@AppListFragment.adapter
        }
    }

    private fun setupSearch() {
        binding.etSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                val query = s?.toString()?.lowercase() ?: ""
                adapter.submitList(
                    if (query.isEmpty()) allApps
                    else allApps.filter {
                        it.appName.lowercase().contains(query) ||
                            it.packageName.lowercase().contains(query)
                    }
                )
            }
            override fun afterTextChanged(s: Editable?) {}
        })
    }

    private fun loadApps() {
        binding.progressApps.visibility = View.VISIBLE
        viewLifecycleOwner.lifecycleScope.launch {
            allApps = withContext(Dispatchers.IO) {
                PermissionAnalyzer(requireContext()).getAllAppsInfo()
            }
            adapter.submitList(allApps)
            binding.progressApps.visibility = View.GONE
            binding.tvAppCount.text = "${allApps.size} apps analyzed"
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
