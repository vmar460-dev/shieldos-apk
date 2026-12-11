package com.valente.shieldos.ui.transparency

import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.fragment.app.Fragment
import com.valente.shieldos.R
import com.valente.shieldos.network.WarpManager

class TransparencyFragment : Fragment() {

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View? {
        return inflater.inflate(R.layout.fragment_transparency, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val prefs = requireContext().getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)

        val tvWarpStatus = view.findViewById<TextView>(R.id.tvWarpStatus)
        val tvTorStatus = view.findViewById<TextView>(R.id.tvTorStatus)
        val tvShadowsocksStatus = view.findViewById<TextView>(R.id.tvShadowsocksStatus)

        val warpEnabled = WarpManager.isEnabled(requireContext())
        val torEnabled = prefs.getBoolean("tor_routing_enabled", false)
        val shadowsocksEnabled = prefs.getBoolean("shadowsocks_enabled", false)

        tvWarpStatus.text = if (warpEnabled) "ON" else "OFF"
        tvTorStatus.text = if (torEnabled) "ON" else "OFF"
        tvShadowsocksStatus.text = if (shadowsocksEnabled) "ON" else "OFF"
    }
}
