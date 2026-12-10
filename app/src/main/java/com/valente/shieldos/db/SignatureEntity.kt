package com.valente.shieldos.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "signatures")
data class SignatureEntity(
    @PrimaryKey val packageName: String,
    val malwareName: String,
    val family: String,
    val severityLevel: Int,
    val updatedAt: Long = System.currentTimeMillis()
)
