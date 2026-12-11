package com.valente.shieldos.ui.vpn

import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import com.valente.shieldos.databinding.FragmentVpnDashboardBinding
import com.valente.shieldos.core.ModeManager

class VpnDashboardFragment : Fragment() {
    private var _binding: FragmentVpnDashboardBinding? = null
    private val binding get() = _binding!!
    private val prefs by lazy { requireContext().getSharedPreferences("shield_prefs", Context.MODE_PRIVATE) }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        _binding = FragmentVpnDashboardBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        updateDashboard()
    }

    override fun onResume() {
        super.onResume()
        updateDashboard()
    }

    private fun updateDashboard() {
        val modeManager = ModeManager(requireContext())
        val monitorEnabled = modeManager.isVpnMonitorEnabled()
        binding.tvVpnStatus.text = if (monitorEnabled) "● Connected" else "○ Disconnected"
        binding.tvVpnStatus.setTextColor(if (monitorEnabled) 0xFF4CAF50.toInt() else 0xFF8E8E93.toInt())

        val dnsKey = prefs.getString("dns_provider", "cloudflare") ?: "cloudflare"
        val dnsDisplay = when (dnsKey) { "quad9" -> "Quad9"; "nextdns" -> "NextDNS"; "custom" -> "Custom"; else -> "Cloudflare" }
        binding.tvDnsProvider.text = "DNS: $dnsDisplay"
        binding.tvKillSwitch.text = if (prefs.getBoolean("kill_switch_enabled", false)) "Kill Switch: ON" else "Kill Switch: OFF"
        binding.tvDaita.text = if (prefs.getBoolean("daita_enabled", false)) "DAITA: ON" else "DAITA: OFF"
        binding.tvTor.text = if (prefs.getBoolean("tor_routing_enabled", false)) "Tor: ON" else "Tor: OFF"
        binding.tvQuantum.text = if (prefs.getBoolean("quantum_resistant_enabled", false)) "Quantum: ON" else "Quantum: OFF"
        binding.tvLanSharing.text = if (prefs.getBoolean("lan_sharing_enabled", false)) "LAN Sharing: ON" else "LAN Sharing: OFF"
        binding.tvIpv6.text = if (prefs.getBoolean("ipv6_tunnel_enabled", false)) "IPv6: ON" else "IPv6: OFF"
        binding.tvAntiCensor.text = if (prefs.getBoolean("anti_censorship_enabled", false)) "Anti-Censorship: ON" else "Anti-Censorship: OFF"
        binding.tvDnsLeak.text = if (prefs.getBoolean("dns_leak_protection", true)) "DNS Leak Protection: ON" else "DNS Leak Protection: OFF"
        binding.tvAutoConnect.text = if (prefs.getBoolean("auto_connect_enabled", false)) "Auto-Connect: ON" else "Auto-Connect: OFF"
        binding.tvMtu.text = "MTU: ${prefs.getInt("vpn_mtu", 1280)}"
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}
