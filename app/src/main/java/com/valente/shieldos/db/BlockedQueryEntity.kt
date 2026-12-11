package com.valente.shieldos.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "blocked_queries")
data class BlockedQueryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val domain: String,
    val timestamp: Long = System.currentTimeMillis(),
    val appPackage: String = "unknown"
)
