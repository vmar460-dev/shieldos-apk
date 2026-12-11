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

enum class AppCategory { ALL, BROWSERS, BANKING, SOCIAL, STREAMING, OTHER }

class AppBypassAdapter(
    private val onToggle: (AppBypassItem, Boolean) -> Unit
) : ListAdapter<AppBypassItem, AppBypassAdapter.ViewHolder>(DIFF) {

    companion object {
        private val DIFF = object : DiffUtil.ItemCallback<AppBypassItem>() {
            override fun areItemsTheSame(a: AppBypassItem, b: AppBypassItem) = a.packageName == b.packageName
            override fun areContentsTheSame(a: AppBypassItem, b: AppBypassItem) = a == b
        }

        // Category detection based on package name prefixes
        private val BROWSER_PACKAGES = listOf("com.android.chrome", "com.chrome", "org.mozilla.firefox",
            "com.brave", "com.opera", "com.microsoft.emmx", "com.sec.android.app.sbrowser",
            "com.mi.globalbrowser", "com.uc.browser", "org.mozilla", "com.kiwibrowser",
            "com.vivaldi", "com.duckduckgo")
        private val BANKING_PACKAGES = listOf("com.chase", "com.bankofamerica", "com.wellsfargo",
            "com.paypal", "com.squareup.cash", "com.venmo", "com.citi", "com.usbank",
            "com.capitalone", "com.td", "com.barclays", "com.hsbc", "com.santander",
            "com.wf.wellsfargomobile", "com.key.bank", "com.regions", "com.ally")
        private val SOCIAL_PACKAGES = listOf("com.facebook", "com.instagram", "com.twitter",
            "com.zhiliaoapp.musically", "com.snapchat", "com.reddit", "com.linkedin",
            "com.pinterest", "com.tumblr", "com.vk", "com.telegram", "org.telegram",
            "com.whatsapp", "com.discord")
        private val STREAMING_PACKAGES = listOf("com.netflix", "com.spotify", "com.google.android.youtube",
            "com.hulu", "com.disney", "tv.twitch", "com.amazon.avod", "com.crunchyroll",
            "com.plexapp", "com.tidal", "com.soundcloud", "com.pandora", "com.deezer",
            "com.hbo", "com.peacocktv")

        fun detectCategory(pkg: String): AppCategory {
            return when {
                BROWSER_PACKAGES.any { pkg.startsWith(it) || pkg.contains(it) } -> AppCategory.BROWSERS
                BANKING_PACKAGES.any { pkg.startsWith(it) || pkg.contains(it) } -> AppCategory.BANKING
                SOCIAL_PACKAGES.any { pkg.startsWith(it) || pkg.contains(it) } -> AppCategory.SOCIAL
                STREAMING_PACKAGES.any { pkg.startsWith(it) || pkg.contains(it) } -> AppCategory.STREAMING
                else -> AppCategory.OTHER
            }
        }
    }

    // Full list of all items (source of truth for filtering)
    private var fullList: List<AppBypassItem> = emptyList()
    private var currentQuery: String = ""
    private var currentCategory: AppCategory = AppCategory.ALL
    private var sortAscending: Boolean = true

    /** Replace the full dataset and re-apply current filters. */
    fun setFullList(items: List<AppBypassItem>) {
        fullList = items
        applyFilters()
    }

    /** Filter by search query (name or package name). */
    fun filter(query: String) {
        currentQuery = query
        applyFilters()
    }

    /** Filter by app category. */
    fun filterByCategory(cat: AppCategory) {
        currentCategory = cat
        applyFilters()
    }

    /** Toggle sort direction. Returns new direction label. */
    fun toggleSort(): String {
        sortAscending = !sortAscending
        applyFilters()
        return if (sortAscending) "A→Z" else "Z→A"
    }

    /** Select / deselect all apps matching the given category. */
    fun bypassCategory(cat: AppCategory, bypass: Boolean) {
        fullList.forEach { item ->
            if (detectCategory(item.packageName) == cat) {
                item.isBypassed = bypass
            }
        }
        applyFilters()
    }

    /** Count how many apps in the full list are currently bypassed. */
    fun bypassCount(): Int = fullList.count { it.isBypassed }

    private fun applyFilters() {
        var filtered = fullList

        // Category filter
        if (currentCategory != AppCategory.ALL) {
            filtered = filtered.filter { detectCategory(it.packageName) == currentCategory }
        }

        // Search filter
        if (currentQuery.isNotBlank()) {
            val q = currentQuery.lowercase()
            filtered = filtered.filter {
                it.appName.lowercase().contains(q) || it.packageName.lowercase().contains(q)
            }
        }

        // Sort
        filtered = if (sortAscending) {
            filtered.sortedBy { it.appName.lowercase() }
        } else {
            filtered.sortedByDescending { it.appName.lowercase() }
        }

        submitList(filtered)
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
