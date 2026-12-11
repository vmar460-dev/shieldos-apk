package com.valente.shieldos.ui.network

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.databinding.ItemNetworkEventBinding
import com.valente.shieldos.db.NetworkEventEntity
import com.valente.shieldos.detection.ThreatIntelligence

class NetworkEventAdapter(
    private val onBlock: (NetworkEventEntity) -> Unit
) : ListAdapter<NetworkEventEntity, NetworkEventAdapter.ViewHolder>(DIFF) {

    class ViewHolder(val binding: ItemNetworkEventBinding) : RecyclerView.ViewHolder(binding.root)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder =
        ViewHolder(ItemNetworkEventBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val event = getItem(position)
        val b = holder.binding
        b.tvNetEventApp.text = event.appName
        b.tvNetEventDest.text = "${event.destIp}:${event.destPort} · ${event.protocol}"
        b.tvNetEventFlagged.visibility = if (event.flagged) View.VISIBLE else View.GONE

        val blocked = ThreatIntelligence.isBlockedIp(event.destIp)
        b.btnNetEventBlock.isEnabled = !blocked
        b.btnNetEventBlock.text = if (blocked) "Blocked" else "Block"
        b.btnNetEventBlock.setOnClickListener {
            onBlock(event)
            b.btnNetEventBlock.isEnabled = false
            b.btnNetEventBlock.text = "Blocked"
        }
    }

    private companion object {
        val DIFF = object : DiffUtil.ItemCallback<NetworkEventEntity>() {
            override fun areItemsTheSame(o: NetworkEventEntity, n: NetworkEventEntity) = o.id == n.id
            override fun areContentsTheSame(o: NetworkEventEntity, n: NetworkEventEntity) = o == n
        }
    }
}
