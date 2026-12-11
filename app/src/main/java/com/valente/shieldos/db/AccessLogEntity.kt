package com.valente.shieldos.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "access_logs")
data class AccessLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val appPackage: String,
    val appName: String,
    val opType: String,
    val timestamp: Long = System.currentTimeMillis(),
    @ColumnInfo(defaultValue = "0") val isBackground: Boolean = false
)
