package com.valente.shieldos.ui.firewall

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageButton
import android.widget.TextView
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.switchmaterial.SwitchMaterial
import com.valente.shieldos.R
import com.valente.shieldos.db.FirewallRuleEntity

class FirewallAdapter(
    private val onToggle: (FirewallRuleEntity, Boolean) -> Unit,
    private val onDelete: (FirewallRuleEntity) -> Unit
) : ListAdapter<FirewallRuleEntity, FirewallAdapter.ViewHolder>(DIFF) {

    companion object {
        val DIFF = object : DiffUtil.ItemCallback<FirewallRuleEntity>() {
            override fun areItemsTheSame(a: FirewallRuleEntity, b: FirewallRuleEntity) = a.id == b.id
            override fun areContentsTheSame(a: FirewallRuleEntity, b: FirewallRuleEntity) = a == b
        }
    }

    inner class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val tvRuleName: TextView = view.findViewById(R.id.tvRuleName)
        val tvHitCount: TextView = view.findViewById(R.id.tvHitCount)
        val switchRule: SwitchMaterial = view.findViewById(R.id.switchRule)
        val btnDelete: ImageButton = view.findViewById(R.id.btnDelete)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val view = LayoutInflater.from(parent.context).inflate(R.layout.item_firewall_rule, parent, false)
        return ViewHolder(view)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val rule = getItem(position)
        holder.tvRuleName.text = if (rule.ruleType == "DOMAIN") rule.domain else "Category: ${rule.category}"
        holder.tvHitCount.text = "Hits: ${rule.hitCount}"
        holder.switchRule.setOnCheckedChangeListener(null)
        holder.switchRule.isChecked = rule.isEnabled
        holder.switchRule.setOnCheckedChangeListener { _, isChecked ->
            onToggle(rule, isChecked)
        }
        holder.btnDelete.setOnClickListener { onDelete(rule) }
    }
}
