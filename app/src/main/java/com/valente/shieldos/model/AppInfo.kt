package com.valente.shieldos.model

data class AppInfo(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val installedAt: Long,
    val updatedAt: Long,
    val isSystemApp: Boolean,
    val requestedPermissions: List<String>,
    val grantedDangerousPermissions: List<String>,
    val riskScore: Int = 0,          // 0–100
    val riskLabel: String = "Safe",
    val purpose: String = "Unknown"
)
