package com.valente.shieldos.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "risk_snapshots")
data class RiskSnapshotEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long = System.currentTimeMillis(),
    val riskScore: Int,
    val activeThreats: Int,
    val acknowledgedThreats: Int
)
