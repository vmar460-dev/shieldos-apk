package com.valente.shieldos.ui.apps

import android.content.res.ColorStateList
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.databinding.ItemConnectedDeviceBinding

data class ConnectedDevice(
    val icon: Int,  // drawable resource
    val name: String,
    val description: String,
    val status: String,  // "SAFE", "SUSPICIOUS", "UNKNOWN"
    val isSuspicious: Boolean = false
)

class ConnectedDevicesAdapter :
    ListAdapter<ConnectedDevice, ConnectedDevicesAdapter.DeviceViewHolder>(DIFF) {

    class DeviceViewHolder(val binding: ItemConnectedDeviceBinding) :
        RecyclerView.ViewHolder(binding.root)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): DeviceViewHolder {
        val binding = ItemConnectedDeviceBinding.inflate(
            LayoutInflater.from(parent.context), parent, false
        )
        return DeviceViewHolder(binding)
    }

    override fun onBindViewHolder(holder: DeviceViewHolder, position: Int) {
        val device = getItem(position)
        val binding = holder.binding

        binding.ivDeviceIcon.setImageResource(device.icon)
        binding.tvDeviceName.text = device.name
        binding.tvDeviceDescription.text = device.description
        binding.tvDeviceStatus.text = device.status

        val statusColor = when {
            device.isSuspicious || device.status == STATUS_SUSPICIOUS -> COLOR_SUSPICIOUS
            device.status == STATUS_SAFE -> COLOR_SAFE
            else -> COLOR_UNKNOWN
        }
        binding.tvDeviceStatus.backgroundTintList = ColorStateList.valueOf(statusColor)
        binding.tvDeviceStatus.setTextColor(
            if (statusColor == COLOR_SAFE) COLOR_DARK_TEXT else COLOR_LIGHT_TEXT
        )
    }

    companion object {
        const val STATUS_SAFE = "SAFE"
        const val STATUS_SUSPICIOUS = "SUSPICIOUS"
        const val STATUS_UNKNOWN = "UNKNOWN"

        private const val COLOR_SAFE = 0xFF34C759.toInt()
        private const val COLOR_SUSPICIOUS = 0xFFFF3B30.toInt()
        private const val COLOR_UNKNOWN = 0xFF8E8E93.toInt()
        private const val COLOR_DARK_TEXT = 0xFF0A0E1A.toInt()
        private const val COLOR_LIGHT_TEXT = 0xFFFFFFFF.toInt()

        private val DIFF = object : DiffUtil.ItemCallback<ConnectedDevice>() {
            override fun areItemsTheSame(o: ConnectedDevice, n: ConnectedDevice) =
                o.icon == n.icon && o.name == n.name
            override fun areContentsTheSame(o: ConnectedDevice, n: ConnectedDevice) = o == n
        }
    }
}
