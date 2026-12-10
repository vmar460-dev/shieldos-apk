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
    private val onAcknowledge: (Threat) -> Unit
) : ListAdapter<Threat, ThreatAdapter.ThreatViewHolder>(DIFF_CALLBACK) {

    inner class ThreatViewHolder(private val binding: ItemThreatBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(threat: Threat) {
            binding.tvThreatTitle.text = threat.title
            binding.tvThreatApp.text = threat.appName
            binding.tvThreatExplanation.text = threat.explanation
            binding.tvRecommendedAction.text = threat.recommendedAction
            binding.chipSeverity.text = threat.severity.label

            val color = when (threat.severity) {
                ThreatSeverity.CRITICAL -> 0xFFB00020.toInt()
                ThreatSeverity.HIGH -> 0xFFE65100.toInt()
                ThreatSeverity.MEDIUM -> 0xFFF57F17.toInt()
                ThreatSeverity.LOW -> 0xFF388E3C.toInt()
            }
            binding.chipSeverity.setChipBackgroundColorResource(android.R.color.transparent)
            binding.chipSeverity.chipBackgroundColor =
                android.content.res.ColorStateList.valueOf(color)
            binding.indicatorBar.setBackgroundColor(color)

            binding.btnAcknowledge.setOnClickListener { onAcknowledge(threat) }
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
