package com.valente.shieldos.model

import com.valente.shieldos.db.ThreatEntity

enum class ThreatSeverity {
    LOW, MEDIUM, HIGH, CRITICAL;

    val colorRes: Int
        get() = when (this) {
            LOW -> android.R.color.holo_green_dark
            MEDIUM -> android.R.color.holo_orange_light
            HIGH -> android.R.color.holo_orange_dark
            CRITICAL -> android.R.color.holo_red_dark
        }

    val label: String
        get() = name
}

data class Threat(
    val id: Long = 0,
    val packageName: String,
    val appName: String,
    val severity: ThreatSeverity,
    val title: String,
    val explanation: String,
    val recommendedAction: String,
    val timestamp: Long = System.currentTimeMillis(),
    val isAcknowledged: Boolean = false,
    val acknowledgedAt: Long? = null
) {
    fun toEntity(): ThreatEntity = ThreatEntity(
        id = id,
        packageName = packageName,
        appName = appName,
        severity = severity.name,
        title = title,
        explanation = explanation,
        recommendedAction = recommendedAction,
        timestamp = timestamp,
        isAcknowledged = isAcknowledged,
        acknowledgedAt = acknowledgedAt
    )

    companion object {
        fun fromEntity(e: ThreatEntity) = Threat(
            id = e.id,
            packageName = e.packageName,
            appName = e.appName,
            severity = runCatching { ThreatSeverity.valueOf(e.severity) }.getOrDefault(ThreatSeverity.LOW),
            title = e.title,
            explanation = e.explanation,
            recommendedAction = e.recommendedAction,
            timestamp = e.timestamp,
            isAcknowledged = e.isAcknowledged,
            acknowledgedAt = e.acknowledgedAt
        )
    }
}
