package com.valente.shieldos.ui.access

import android.text.format.DateFormat
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.valente.shieldos.databinding.ItemAccessLogBinding
import com.valente.shieldos.db.AccessLogEntity

class AccessLogAdapter : ListAdapter<AccessLogEntity, AccessLogAdapter.ViewHolder>(DIFF) {

    class ViewHolder(val binding: ItemAccessLogBinding) : RecyclerView.ViewHolder(binding.root)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder =
        ViewHolder(ItemAccessLogBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val log = getItem(position)
        val b = holder.binding
        b.tvAccessAppName.text = log.appName
        b.tvAccessOpType.text = log.opType
        b.tvAccessTimestamp.text =
            "Checked " + DateFormat.format("MMM d, HH:mm", log.timestamp) + " · " + log.appPackage
    }

    private companion object {
        val DIFF = object : DiffUtil.ItemCallback<AccessLogEntity>() {
            override fun areItemsTheSame(o: AccessLogEntity, n: AccessLogEntity) =
                o.appPackage == n.appPackage && o.opType == n.opType
            override fun areContentsTheSame(o: AccessLogEntity, n: AccessLogEntity) =
                o.copy(id = 0) == n.copy(id = 0)
        }
    }
}
