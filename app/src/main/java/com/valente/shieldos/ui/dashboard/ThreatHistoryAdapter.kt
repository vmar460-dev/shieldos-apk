package com.valente.shieldos.ui.dashboard

import android.content.res.ColorStateList
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.databinding.ItemThreatHistoryBinding
import com.valente.shieldos.model.Threat
import com.valente.shieldos.model.ThreatSeverity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class ThreatHistoryAdapter(
    private val onRestore: (Threat) -> Unit
) : ListAdapter<Threat, ThreatHistoryAdapter.HistoryViewHolder>(DIFF_CALLBACK) {

    private val dateFormat = SimpleDateFormat("HH:mm dd/MM/yyyy", Locale.getDefault())

    inner class HistoryViewHolder(private val binding: ItemThreatHistoryBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(threat: Threat) {
            binding.tvHistoryTitle.text = threat.title
            binding.tvHistoryApp.text = threat.appName
            binding.chipHistorySeverity.text = threat.severity.label

            val color = when (threat.severity) {
                ThreatSeverity.CRITICAL -> 0xFFFF3B30.toInt()
                ThreatSeverity.HIGH -> 0xFFFF9500.toInt()
                ThreatSeverity.MEDIUM -> 0xFFFFCC00.toInt()
                ThreatSeverity.LOW -> 0xFF34C759.toInt()
            }
            binding.chipHistorySeverity.setTextColor(
                if (threat.severity == ThreatSeverity.CRITICAL) 0xFFFFFFFF.toInt() else 0xFF0A0E1A.toInt()
            )
            binding.chipHistorySeverity.chipBackgroundColor = ColorStateList.valueOf(color)
            binding.historyIndicatorBar.setBackgroundColor(color)

            // Threats dismissed before v1.6.0 have no recorded time
            val at = threat.acknowledgedAt
            binding.tvHistoryTimestamp.text = if (at != null) {
                "Dismissed: ${dateFormat.format(Date(at))}"
            } else {
                "Dismissed: time not recorded"
            }

            binding.btnRestore.setOnClickListener { onRestore(threat) }
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): HistoryViewHolder {
        val binding = ItemThreatHistoryBinding.inflate(
            LayoutInflater.from(parent.context), parent, false
        )
        return HistoryViewHolder(binding)
    }

    override fun onBindViewHolder(holder: HistoryViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    companion object {
        private val DIFF_CALLBACK = object : DiffUtil.ItemCallback<Threat>() {
            override fun areItemsTheSame(o: Threat, n: Threat) = o.id == n.id
            override fun areContentsTheSame(o: Threat, n: Threat) = o == n
        }
    }
}
