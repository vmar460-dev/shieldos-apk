package com.valente.shieldos.ui.apps

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.usb.UsbManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import com.valente.shieldos.R
import com.valente.shieldos.databinding.FragmentNetworkBinding
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.snackbar.Snackbar
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.detection.ThreatIntelligence
import com.valente.shieldos.network.VpnMonitor
import com.valente.shieldos.ui.network.NetworkEventAdapter
import kotlinx.coroutines.launch

/**
 * Network tab: connected devices (WiFi, Bluetooth, VPN, USB) plus VPN-monitor statistics.
 */
class NetworkFragment : Fragment() {

    private var _binding: FragmentNetworkBinding? = null
    private val binding get() = _binding!!

    private val devicesAdapter = ConnectedDevicesAdapter()

    private val networkEventAdapter = NetworkEventAdapter { event ->
        try {
            ThreatIntelligence.blockIp(requireContext(), event.destIp)
            _binding?.let {
                Snackbar.make(it.root, "Blocked ${event.destIp} while the monitor is on", Snackbar.LENGTH_SHORT).show()
            }
        } catch (e: Exception) { /* fragment detached */ }
    }

    private val bluetoothPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            if (_binding != null) refresh()
        }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        _binding = FragmentNetworkBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.rvConnectedDevices.apply {
            layoutManager = LinearLayoutManager(requireContext())
            adapter = devicesAdapter
        }
        try {
            ThreatIntelligence.loadBlockedIps(requireContext())
        } catch (e: Exception) { /* ignore */ }
        binding.rvNetworkEvents.apply {
            layoutManager = LinearLayoutManager(requireContext())
            adapter = networkEventAdapter
        }
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                try {
                    val app = requireContext().applicationContext as ShieldOSApplication
                    app.database.networkEventDao().getRecent(100).collect { events ->
                        networkEventAdapter.submitList(events)
                        // Collapse the empty list so the message sits under its header
                        _binding?.rvNetworkEvents?.visibility =
                            if (events.isEmpty()) View.GONE else View.VISIBLE
                        _binding?.tvEmptyNetworkEvents?.visibility =
                            if (events.isEmpty()) View.VISIBLE else View.GONE
                    }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // DB unavailable — list stays empty
                }
            }
        }
        // Ad/tracker blocked count — refresh every time fragment is STARTED
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                try {
                    val app = requireContext().applicationContext as ShieldOSApplication
                    val startOfDay = run {
                        val cal = java.util.Calendar.getInstance()
                        cal.set(java.util.Calendar.HOUR_OF_DAY, 0)
                        cal.set(java.util.Calendar.MINUTE, 0)
                        cal.set(java.util.Calendar.SECOND, 0)
                        cal.set(java.util.Calendar.MILLISECOND, 0)
                        cal.timeInMillis
                    }
                    val count = app.database.blockedQueryDao().countToday(startOfDay)
                    _binding?.tvAdBlockStats?.text = "Ad & Tracker Shield: $count blocked today"
                } catch (e: Exception) {
                    _binding?.tvAdBlockStats?.text = "Ad & Tracker Shield: Enable VPN to start blocking"
                }
            }
        }
        binding.btnRefresh.setOnClickListener {
            // Only prompt for Bluetooth access on an explicit user action
            if (needsBluetoothPermission()) {
                try {
                    bluetoothPermissionLauncher.launch(Manifest.permission.BLUETOOTH_CONNECT)
                } catch (e: Exception) {
                    refresh()
                }
            } else {
                refresh()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        val devices = mutableListOf<ConnectedDevice>()
        devices += wifiDevice()
        devices += vpnDevice()
        devices += bluetoothDevices()
        devices += usbDevices()
        devicesAdapter.submitList(devices)
        binding.tvNetworkInfo.text = buildNetworkInfo()
    }

    // ---- WiFi ----------------------------------------------------------------

    @Suppress("DEPRECATION")
    private fun wifiDevice(): ConnectedDevice {
        val icon = R.drawable.ic_network
        return try {
            val ctx = requireContext().applicationContext
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val onWifi = cm.allNetworks.any { network ->
                cm.getNetworkCapabilities(network)
                    ?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
            }
            if (!onWifi) {
                return ConnectedDevice(icon, "WiFi", "Not connected", ConnectedDevicesAdapter.STATUS_UNKNOWN)
            }

            val wm = ctx.getSystemService(Context.WIFI_SERVICE) as WifiManager
            val info: WifiInfo? = try {
                wm.connectionInfo
            } catch (e: Exception) {
                null
            }

            val rawSsid = info?.ssid?.trim('"')
            val ssidKnown = !rawSsid.isNullOrBlank() && rawSsid != "<unknown ssid>"
            val name = if (ssidKnown) "WiFi: $rawSsid" else "WiFi"
            val baseDescription =
                if (ssidKnown) "Connected" else "Connected (network name hidden by Android)"

            // Open (unencrypted) networks are flagged; only detectable on Android 12+
            val isOpen = try {
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                    info?.currentSecurityType == WifiInfo.SECURITY_TYPE_OPEN
            } catch (e: Exception) {
                false
            }

            if (isOpen) {
                ConnectedDevice(
                    icon, name, "Open network — traffic is not encrypted",
                    ConnectedDevicesAdapter.STATUS_SUSPICIOUS, isSuspicious = true
                )
            } else {
                ConnectedDevice(icon, name, baseDescription, ConnectedDevicesAdapter.STATUS_SAFE)
            }
        } catch (e: SecurityException) {
            ConnectedDevice(icon, "WiFi", "Permission required", ConnectedDevicesAdapter.STATUS_UNKNOWN)
        } catch (e: Exception) {
            ConnectedDevice(icon, "WiFi", "Unavailable", ConnectedDevicesAdapter.STATUS_UNKNOWN)
        }
    }

    // ---- VPN -----------------------------------------------------------------

    @Suppress("DEPRECATION")
    private fun vpnDevice(): ConnectedDevice {
        val icon = R.drawable.ic_shield
        return try {
            val cm = requireContext().applicationContext
                .getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val vpnActive = cm.allNetworks.any { network ->
                cm.getNetworkCapabilities(network)
                    ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }
            if (vpnActive) {
                ConnectedDevice(icon, "VPN", "Active — traffic is routed through a VPN", ConnectedDevicesAdapter.STATUS_SAFE)
            } else {
                ConnectedDevice(icon, "VPN", "Not active", ConnectedDevicesAdapter.STATUS_UNKNOWN)
            }
        } catch (e: Exception) {
            ConnectedDevice(icon, "VPN", "Unavailable", ConnectedDevicesAdapter.STATUS_UNKNOWN)
        }
    }

    // ---- Bluetooth -----------------------------------------------------------

    private fun needsBluetoothPermission(): Boolean = try {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            ContextCompat.checkSelfPermission(
                requireContext(), Manifest.permission.BLUETOOTH_CONNECT
            ) != PackageManager.PERMISSION_GRANTED
    } catch (e: Exception) {
        false
    }

    private fun bluetoothDevices(): List<ConnectedDevice> {
        val icon = R.drawable.ic_bluetooth
        return try {
            val manager = requireContext().applicationContext
                .getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            val adapter = manager?.adapter
                ?: return listOf(
                    ConnectedDevice(icon, "Bluetooth", "Not supported on this device", ConnectedDevicesAdapter.STATUS_UNKNOWN)
                )

            if (needsBluetoothPermission()) {
                return listOf(
                    ConnectedDevice(icon, "Bluetooth", "Permission required — tap Refresh to grant", ConnectedDevicesAdapter.STATUS_UNKNOWN)
                )
            }
            if (!adapter.isEnabled) {
                return listOf(
                    ConnectedDevice(icon, "Bluetooth", "Turned off", ConnectedDevicesAdapter.STATUS_UNKNOWN)
                )
            }

            val paired = adapter.bondedDevices?.toList().orEmpty()
            if (paired.isEmpty()) {
                listOf(ConnectedDevice(icon, "Bluetooth", "No paired devices", ConnectedDevicesAdapter.STATUS_SAFE))
            } else {
                paired.map { device ->
                    val name = try {
                        device.name
                    } catch (e: SecurityException) {
                        null
                    }
                    val address = try {
                        device.address
                    } catch (e: Exception) {
                        null
                    }
                    if (name.isNullOrBlank()) {
                        // Paired devices that don't report a name deserve a second look
                        ConnectedDevice(
                            icon, address ?: "Unnamed device", "Paired Bluetooth device (no name reported)",
                            ConnectedDevicesAdapter.STATUS_UNKNOWN
                        )
                    } else {
                        ConnectedDevice(
                            icon, name, "Paired Bluetooth device" + (address?.let { " · $it" } ?: ""),
                            ConnectedDevicesAdapter.STATUS_SAFE
                        )
                    }
                }
            }
        } catch (e: SecurityException) {
            listOf(ConnectedDevice(icon, "Bluetooth", "Permission required", ConnectedDevicesAdapter.STATUS_UNKNOWN))
        } catch (e: Exception) {
            listOf(ConnectedDevice(icon, "Bluetooth", "Unavailable", ConnectedDevicesAdapter.STATUS_UNKNOWN))
        }
    }

    // ---- USB -----------------------------------------------------------------

    private fun usbDevices(): List<ConnectedDevice> {
        val icon = R.drawable.ic_usb
        return try {
            val usb = requireContext().applicationContext
                .getSystemService(Context.USB_SERVICE) as? UsbManager
            val attached = usb?.deviceList?.values?.toList().orEmpty()
            if (attached.isEmpty()) {
                listOf(ConnectedDevice(icon, "USB", "No USB devices attached", ConnectedDevicesAdapter.STATUS_SAFE))
            } else {
                attached.map { device ->
                    val product = try {
                        device.productName
                    } catch (e: Exception) {
                        null
                    }
                    val maker = try {
                        device.manufacturerName
                    } catch (e: Exception) {
                        null
                    }
                    ConnectedDevice(
                        icon,
                        product?.takeIf { it.isNotBlank() } ?: "USB device",
                        listOfNotNull(
                            maker?.takeIf { it.isNotBlank() },
                            "VID ${device.vendorId} / PID ${device.productId}"
                        ).joinToString(" · "),
                        // An attached USB peripheral can't be verified from here
                        ConnectedDevicesAdapter.STATUS_UNKNOWN
                    )
                }
            }
        } catch (e: Exception) {
            listOf(ConnectedDevice(icon, "USB", "Unavailable", ConnectedDevicesAdapter.STATUS_UNKNOWN))
        }
    }

    // ---- VPN monitor statistics (original network info) ----------------------

    private fun buildNetworkInfo(): String = try {
        val tops = VpnMonitor.getTopDestinations(10)
        val suspicious = VpnMonitor.getSuspiciousConnections()

        val sb = StringBuilder()
        sb.appendLine("Top Destinations:")
        if (tops.isEmpty()) {
            sb.appendLine("  No connections recorded yet. Enable VPN monitor in Settings.")
        } else {
            tops.forEach { (ip, count) -> sb.appendLine("  $ip  →  $count packets") }
        }
        sb.appendLine()
        sb.appendLine("Suspicious Connections: ${suspicious.size}")
        suspicious.take(5).forEach { sb.appendLine("  ${it.destIp}") }
        sb.toString()
    } catch (e: Exception) {
        "Network statistics unavailable."
    }

    override fun onDestroyView() {
        binding.rvNetworkEvents.adapter = null
        super.onDestroyView()
        _binding = null
    }
}
