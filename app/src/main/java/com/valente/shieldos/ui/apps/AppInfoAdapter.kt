package com.valente.shieldos.ui.apps

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.databinding.ItemAppBinding
import com.valente.shieldos.model.AppInfo

class AppInfoAdapter : ListAdapter<AppInfo, AppInfoAdapter.AppViewHolder>(DIFF) {

    inner class AppViewHolder(private val binding: ItemAppBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(app: AppInfo) {
            binding.tvAppName.text = app.appName
            binding.tvPackageName.text = app.packageName
            binding.tvRiskScore.text = "Risk: ${app.riskScore}/100"
            binding.tvRiskLabel.text = app.riskLabel
            binding.tvPermCount.text = "${app.grantedDangerousPermissions.size} dangerous perms"
            binding.progressRisk.progress = app.riskScore

            val color = when {
                app.riskScore >= 80 -> 0xFFB00020.toInt()
                app.riskScore >= 60 -> 0xFFE65100.toInt()
                app.riskScore >= 35 -> 0xFFF57F17.toInt()
                else -> 0xFF388E3C.toInt()
            }
            binding.tvRiskLabel.setTextColor(color)
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): AppViewHolder {
        val binding = ItemAppBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return AppViewHolder(binding)
    }

    override fun onBindViewHolder(holder: AppViewHolder, position: Int) =
        holder.bind(getItem(position))

    companion object {
        private val DIFF = object : DiffUtil.ItemCallback<AppInfo>() {
            override fun areItemsTheSame(o: AppInfo, n: AppInfo) = o.packageName == n.packageName
            override fun areContentsTheSame(o: AppInfo, n: AppInfo) = o == n
        }
    }
}
