package com.valente.shieldos.ui.vpn

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.databinding.ItemAppBypassBinding

data class AppBypassItem(
    val packageName: String,
    val appName: String,
    val icon: android.graphics.drawable.Drawable?,
    var isBypassed: Boolean
)

class AppBypassAdapter(
    private val onToggle: (AppBypassItem, Boolean) -> Unit
) : ListAdapter<AppBypassItem, AppBypassAdapter.ViewHolder>(DIFF) {

    companion object {
        private val DIFF = object : DiffUtil.ItemCallback<AppBypassItem>() {
            override fun areItemsTheSame(a: AppBypassItem, b: AppBypassItem) = a.packageName == b.packageName
            override fun areContentsTheSame(a: AppBypassItem, b: AppBypassItem) = a == b
        }
    }

    inner class ViewHolder(private val binding: ItemAppBypassBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(item: AppBypassItem) {
            binding.tvAppName.text = item.appName
            binding.tvPackageName.text = item.packageName
            binding.ivAppIcon.setImageDrawable(item.icon)
            // Suppress listener loop when rebinding
            binding.checkBypass.setOnCheckedChangeListener(null)
            binding.checkBypass.isChecked = item.isBypassed
            binding.checkBypass.setOnCheckedChangeListener { _, checked ->
                item.isBypassed = checked
                onToggle(item, checked)
            }
            binding.root.setOnClickListener {
                val newState = !binding.checkBypass.isChecked
                binding.checkBypass.isChecked = newState
            }
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val binding = ItemAppBypassBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return ViewHolder(binding)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        holder.bind(getItem(position))
    }
}
