package com.valente.shieldos.ui.apps

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.fragment.app.Fragment
import com.valente.shieldos.R
import com.valente.shieldos.network.VpnMonitor

/**
 * Simple network statistics fragment reachable via bottom nav.
 */
class NetworkFragment : Fragment() {

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        // Inflate a minimal layout (reuses fragment_app_list structure)
        val root = inflater.inflate(R.layout.fragment_network, container, false)
        return root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val tvInfo = view.findViewById<TextView>(R.id.tvNetworkInfo)
        val tops = VpnMonitor.getTopDestinations(10)
        val suspicious = VpnMonitor.getSuspiciousConnections()

        val sb = StringBuilder()
        sb.appendLine("=== Network Monitor ===\n")
        sb.appendLine("Top Destinations:")
        if (tops.isEmpty()) {
            sb.appendLine("  No connections recorded yet. Enable VPN monitor in Settings.")
        } else {
            tops.forEach { (ip, count) -> sb.appendLine("  $ip  →  $count packets") }
        }
        sb.appendLine()
        sb.appendLine("Suspicious Connections: ${suspicious.size}")
        suspicious.take(5).forEach { sb.appendLine("  ${it.destIp}") }

        tvInfo?.text = sb.toString()
    }
}
