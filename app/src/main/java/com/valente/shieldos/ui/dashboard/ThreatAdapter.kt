package com.valente.shieldos.ui.dashboard

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.databinding.ItemThreatBinding
import com.valente.shieldos.model.Threat
import com.valente.shieldos.model.ThreatSeverity

class ThreatAdapter(
    private val onAcknowledge: (Threat) -> Unit,
    private val onAcknowledgeAll: (Threat) -> Unit = {}
) : ListAdapter<Threat, ThreatAdapter.ThreatViewHolder>(DIFF_CALLBACK) {

    inner class ThreatViewHolder(private val binding: ItemThreatBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(threat: Threat) {
            // Recycled views may still be faded out / mid-animation
            binding.root.animate().cancel()
            binding.root.alpha = 1f
            binding.btnAcknowledge.isEnabled = true

            binding.tvThreatTitle.text = threat.title
            binding.tvThreatApp.text = threat.appName
            binding.tvThreatExplanation.text = threat.explanation
            binding.tvRecommendedAction.text = threat.recommendedAction
            binding.chipSeverity.text = threat.severity.label

            val color = when (threat.severity) {
                ThreatSeverity.CRITICAL -> 0xFFFF3B30.toInt()
                ThreatSeverity.HIGH -> 0xFFFF9500.toInt()
                ThreatSeverity.MEDIUM -> 0xFFFFCC00.toInt()
                ThreatSeverity.LOW -> 0xFF34C759.toInt()
            }
            // Dark label on the bright badges, white on red
            binding.chipSeverity.setTextColor(
                if (threat.severity == ThreatSeverity.CRITICAL) 0xFFFFFFFF.toInt() else 0xFF0A0E1A.toInt()
            )
            binding.chipSeverity.chipBackgroundColor =
                android.content.res.ColorStateList.valueOf(color)
            binding.indicatorBar.setBackgroundColor(color)

            binding.btnAcknowledge.setOnClickListener {
                val appName = threat.appName.ifBlank { threat.packageName }
                // Count how many OTHER active threats exist for this same app
                val othersCount = currentList.count {
                    it.packageName == threat.packageName && it.id != threat.id
                }

                if (othersCount > 0) {
                    // Offer to dismiss just this one OR all from this app
                    androidx.appcompat.app.AlertDialog.Builder(binding.root.context)
                        .setTitle("Acknowledge threat")
                        .setMessage("$appName has $othersCount other active alert(s). Dismiss just this one, or all alerts from $appName?")
                        .setPositiveButton("All from $appName") { _, _ ->
                            binding.btnAcknowledge.isEnabled = false
                            binding.root.animate().alpha(0f).setDuration(300)
                                .withEndAction { onAcknowledgeAll(threat) }.start()
                        }
                        .setNegativeButton("Just this one") { _, _ ->
                            binding.btnAcknowledge.isEnabled = false
                            binding.root.animate().alpha(0f).setDuration(300)
                                .withEndAction { onAcknowledge(threat) }.start()
                        }
                        .setNeutralButton("Cancel", null)
                        .show()
                } else {
                    // Only one threat from this app — dismiss directly
                    binding.btnAcknowledge.isEnabled = false
                    binding.root.animate().alpha(0f).setDuration(300)
                        .withEndAction { onAcknowledge(threat) }.start()
                }
            }
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ThreatViewHolder {
        val binding = ItemThreatBinding.inflate(
            LayoutInflater.from(parent.context), parent, false
        )
        return ThreatViewHolder(binding)
    }

    override fun onBindViewHolder(holder: ThreatViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    companion object {
        private val DIFF_CALLBACK = object : DiffUtil.ItemCallback<Threat>() {
            override fun areItemsTheSame(o: Threat, n: Threat) = o.id == n.id
            override fun areContentsTheSame(o: Threat, n: Threat) = o == n
        }
    }
}
