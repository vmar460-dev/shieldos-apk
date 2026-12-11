package com.valente.shieldos.detection

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

data class BehaviorData(
    val avgDailyLaunches: Float,
    val typicalHoursActive: Set<Int>,
    val knownPermissions: Set<String>,
    val lastUpdated: Long
)

/**
 * Per-app behaviour baseline. For the first 7 days after install the app only
 * learns; afterwards deviations from the stored baseline are reported as anomalies.
 */
object BehaviorBaseline {

    private const val PREFS = "behavior_baseline"
    private const val KEY_INSTALL_DATE = "install_date"
    private const val KEY_BASELINE_PREFIX = "baseline_"
    private const val LEARNING_DAYS = 7
    private const val DAY_MS = 24L * 60 * 60 * 1000

    private fun prefs(ctx: Context): SharedPreferences =
        ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun installDate(ctx: Context): Long {
        val p = prefs(ctx)
        var date = p.getLong(KEY_INSTALL_DATE, 0L)
        if (date <= 0L) {
            date = System.currentTimeMillis()
            p.edit().putLong(KEY_INSTALL_DATE, date).apply()
        }
        return date
    }

    fun isLearningMode(ctx: Context): Boolean = try {
        System.currentTimeMillis() - installDate(ctx) < LEARNING_DAYS * DAY_MS
    } catch (e: Exception) {
        false
    }

    fun getDaysRemaining(ctx: Context): Int = try {
        val elapsed = System.currentTimeMillis() - installDate(ctx)
        val remainingMs = LEARNING_DAYS * DAY_MS - elapsed
        if (remainingMs <= 0) 0 else ((remainingMs + DAY_MS - 1) / DAY_MS).toInt()
    } catch (e: Exception) {
        0
    }

    fun loadBaseline(ctx: Context, pkg: String): BehaviorData? = try {
        val raw = prefs(ctx).getString(KEY_BASELINE_PREFIX + pkg, null)
        if (raw == null) {
            null
        } else {
            val json = JSONObject(raw)
            val hours = json.optJSONArray("typicalHoursActive") ?: JSONArray()
            val perms = json.optJSONArray("knownPermissions") ?: JSONArray()
            BehaviorData(
                avgDailyLaunches = json.optDouble("avgDailyLaunches", 0.0).toFloat(),
                typicalHoursActive = (0 until hours.length()).map { hours.getInt(it) }.toSet(),
                knownPermissions = (0 until perms.length()).map { perms.getString(it) }.toSet(),
                lastUpdated = json.optLong("lastUpdated", 0L)
            )
        }
    } catch (e: Exception) {
        null
    }

    fun saveBaseline(ctx: Context, pkg: String, data: BehaviorData) {
        try {
            val json = JSONObject()
                .put("avgDailyLaunches", data.avgDailyLaunches.toDouble())
                .put("typicalHoursActive", JSONArray(data.typicalHoursActive.toList()))
                .put("knownPermissions", JSONArray(data.knownPermissions.toList()))
                .put("lastUpdated", data.lastUpdated)
            prefs(ctx).edit().putString(KEY_BASELINE_PREFIX + pkg, json.toString()).apply()
        } catch (e: Exception) { /* best effort */ }
    }

    /**
     * Compares current behaviour to the stored baseline.
     * Returns an empty list while learning or when no baseline exists yet.
     */
    fun analyzeAnomaly(
        ctx: Context,
        pkg: String,
        currentLaunches: Int,
        currentHour: Int,
        currentPermissions: Set<String>
    ): List<String> {
        if (isLearningMode(ctx)) return emptyList()
        val baseline = loadBaseline(ctx, pkg) ?: return emptyList()
        val anomalies = mutableListOf<String>()

        if (baseline.avgDailyLaunches > 0f && currentLaunches > baseline.avgDailyLaunches * 10) {
            anomalies += "Launched $currentLaunches times today (typical: ${"%.1f".format(baseline.avgDailyLaunches)}/day)"
        }
        if (baseline.typicalHoursActive.isNotEmpty() && currentHour !in baseline.typicalHoursActive) {
            anomalies += "Active at an unusual hour ($currentHour:00)"
        }
        val newPermissions = currentPermissions - baseline.knownPermissions
        if (newPermissions.isNotEmpty()) {
            anomalies += "New permissions: " + newPermissions.joinToString(", ") { it.substringAfterLast('.') }
        }
        return anomalies
    }
}
