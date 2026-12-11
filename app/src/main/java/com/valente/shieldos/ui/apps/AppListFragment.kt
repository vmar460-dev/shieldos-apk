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
                PermissionAnalyzer(requireContext()).getAllAppsInfo().map { app ->
                    app.copy(purpose = detectPurpose(app.packageName))
                }
            }
            adapter.submitList(allApps)
            binding.progressApps.visibility = View.GONE
            binding.tvAppCount.text = "${allApps.size} apps analyzed"
        }
    }

    private fun detectPurpose(packageName: String): String {
        val pkg = packageName.lowercase()
        return when {
            pkg.startsWith("com.android.") || pkg.startsWith("com.google.android.") -> "System"
            listOf("bank","pay","wallet","finance","cash","credit","chase","wellsfargo","barclays","hsbc","revolut").any { pkg.contains(it) } -> "Banking"
            listOf("message","chat","talk","sms","messenger","signal","whatsapp","telegram","discord","slack","viber").any { pkg.contains(it) } -> "Messaging"
            listOf("browser","chrome","firefox","safari","opera","edge","brave","duckduck").any { pkg.contains(it) } -> "Browser"
            listOf("camera","photo","gallery","picture","snap").any { pkg.contains(it) } -> "Camera/Photos"
            listOf("shop","amazon","ebay","store","market","commerce").any { pkg.contains(it) } -> "Shopping"
            listOf("social","facebook","instagram","twitter","tiktok","linkedin","reddit").any { pkg.contains(it) } -> "Social Media"
            listOf("game","play","puzzle","arcade").any { pkg.contains(it) } -> "Gaming"
            listOf("music","spotify","podcast","audio","sound").any { pkg.contains(it) } -> "Media"
            listOf("vpn","security","antivirus","protect").any { pkg.contains(it) } -> "Security"
            listOf("mail","email","gmail","outlook").any { pkg.contains(it) } -> "Email"
            listOf("systemui","launcher","settings").any { pkg.contains(it) } -> "System"
            else -> "Utility"
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
