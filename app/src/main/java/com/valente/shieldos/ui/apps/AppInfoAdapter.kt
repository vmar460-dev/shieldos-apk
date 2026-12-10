package com.valente.shieldos.ui.apps

import android.content.res.ColorStateList
import android.graphics.drawable.Drawable
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.R
import com.valente.shieldos.databinding.ItemAppBinding
import com.valente.shieldos.model.AppInfo

class AppInfoAdapter : ListAdapter<AppInfo, AppInfoAdapter.AppViewHolder>(DIFF) {

    class AppViewHolder(val binding: ItemAppBinding) : RecyclerView.ViewHolder(binding.root)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): AppViewHolder {
        val binding = ItemAppBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return AppViewHolder(binding)
    }

    override fun onBindViewHolder(holder: AppViewHolder, position: Int) {
        val app = getItem(position)
        val binding = holder.binding
        val context = binding.root.context

        binding.tvAppName.text = app.appName
        binding.tvPackageName.text = app.packageName
        binding.tvPurpose.text = app.purpose
        binding.tvRiskScore.text = "Risk: ${app.riskScore}/100"
        binding.tvRiskLabel.text = app.riskLabel
        binding.tvPermCount.text = "${app.grantedDangerousPermissions.size} dangerous perms"

        // Real app icon, falling back to the placeholder if the package is gone or unreadable
        val icon: Drawable? = try {
            context.packageManager.getApplicationIcon(app.packageName)
        } catch (e: Exception) {
            null
        }
        if (icon != null) {
            binding.ivAppIcon.imageTintList = null
            binding.ivAppIcon.setImageDrawable(icon)
        } else {
            binding.ivAppIcon.setImageResource(R.drawable.ic_apps)
            binding.ivAppIcon.imageTintList = ColorStateList.valueOf(COLOR_SECONDARY)
        }

        // Risk label color by level
        val riskColor = when (app.riskLabel) {
            "Critical" -> COLOR_CRITICAL
            "High" -> COLOR_HIGH
            "Medium" -> COLOR_MEDIUM
            else -> COLOR_LOW // Low / Safe
        }
        binding.tvRiskLabel.setTextColor(riskColor)

        // Gold risk bar
        binding.progressRisk.progressTintList = ColorStateList.valueOf(COLOR_GOLD)
        binding.progressRisk.progressBackgroundTintList = ColorStateList.valueOf(COLOR_TRACK)
        binding.progressRisk.progress = app.riskScore
    }

    companion object {
        private const val COLOR_GOLD = 0xFFC9A84C.toInt()
        private const val COLOR_TRACK = 0xFF8E8E93.toInt()
        private const val COLOR_SECONDARY = 0xFF8E8E93.toInt()
        private const val COLOR_CRITICAL = 0xFFFF3B30.toInt()
        private const val COLOR_HIGH = 0xFFFF9500.toInt()
        private const val COLOR_MEDIUM = 0xFFFFCC00.toInt()
        private const val COLOR_LOW = 0xFF34C759.toInt()

        private val DIFF = object : DiffUtil.ItemCallback<AppInfo>() {
            override fun areItemsTheSame(o: AppInfo, n: AppInfo) = o.packageName == n.packageName
            override fun areContentsTheSame(o: AppInfo, n: AppInfo) = o == n
        }
    }
}
