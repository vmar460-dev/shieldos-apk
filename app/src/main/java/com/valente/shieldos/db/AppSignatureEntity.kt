package com.valente.shieldos.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "app_signatures")
data class AppSignatureEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val certHash: String,
    val firstSeen: Long
)
