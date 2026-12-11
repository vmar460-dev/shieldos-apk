package com.valente.shieldos.ui.setup

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.RadioGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.valente.shieldos.R
import com.valente.shieldos.core.AppMode

class OnboardingAdapter(
    private val activity: OnboardingActivity
) : RecyclerView.Adapter<OnboardingAdapter.PageViewHolder>() {

    data class OnboardingPage(
        val title: String,
        val subtitle: String,
        val body: String,
        val showModeSelection: Boolean = false,
        val showVpnButton: Boolean = false,
        val isLastPage: Boolean = false
    )

    private val pages = listOf(
        OnboardingPage(
            title = "🛡️ Templar Shield",
            subtitle = "Your on-device privacy guardian",
            body = "Templar Shield protects your device with on-device threat scanning, real-time network monitoring, DNS-level ad blocking, and local AI analysis — all without sending your data to any server."
        ),
        OnboardingPage(
            title = "🔒 Local Security",
            subtitle = "Everything stays on your phone",
            body = "• Threat Scanner — analyzes installed apps for malware signatures\n• AI Bot — monitors app behavior patterns locally\n• Clipboard Monitor — alerts on sensitive data access\n• Firewall — blocks known malicious domains at the DNS level\n\nChoose your security mode:",
            showModeSelection = true
        ),
        OnboardingPage(
            title = "🌐 VPN Permission",
            subtitle = "To watch network traffic, we need one permission",
            body = "Templar Shield creates a local VPN on your device to intercept and analyze outgoing connections.\n\n✅ This VPN stays entirely on your phone\n✅ No traffic is sent to our servers\n✅ You can disable it any time in Settings\n\nTap 'Grant VPN Permission' below and tap OK on the next screen."
        ),
        OnboardingPage(
            title = "✅ You're Protected",
            subtitle = "Templar Shield is ready",
            body = "Active protections:\n• 🔍 Threat scanning enabled\n• 🤖 AI behavioral analysis running\n• 📋 Clipboard monitoring active\n• 🌐 Network monitor ready\n• 🔥 Firewall rules loaded\n• 🔐 DNS-over-HTTPS configured\n\nTap 'Start Protecting' to launch the dashboard.",
            isLastPage = true
        )
    )

    override fun getItemCount() = pages.size

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): PageViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_onboarding_page, parent, false)
        return PageViewHolder(view)
    }

    override fun onBindViewHolder(holder: PageViewHolder, position: Int) {
        holder.bind(pages[position])
    }

    inner class PageViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val tvTitle: TextView = itemView.findViewById(R.id.tvOnboardingTitle)
        private val tvSubtitle: TextView = itemView.findViewById(R.id.tvOnboardingSubtitle)
        private val tvBody: TextView = itemView.findViewById(R.id.tvOnboardingBody)
        private val rgMode: RadioGroup = itemView.findViewById(R.id.rgOnboardingMode)

        fun bind(page: OnboardingPage) {
            tvTitle.text = page.title
            tvSubtitle.text = page.subtitle
            tvBody.text = page.body

            if (page.showModeSelection) {
                rgMode.visibility = View.VISIBLE
                rgMode.setOnCheckedChangeListener { _, checkedId ->
                    val mode = when (checkedId) {
                        R.id.rbStandard -> AppMode.STANDARD
                        R.id.rbGraphene -> AppMode.GRAPHENE_OS
                        else -> AppMode.STANDARD
                    }
                    activity.selectMode(mode)
                }
                // Default to standard
                rgMode.check(R.id.rbStandard)
            } else {
                rgMode.visibility = View.GONE
            }
        }
    }
}
