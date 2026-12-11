package com.valente.shieldos.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface RiskSnapshotDao {

    @Insert
    suspend fun insert(snapshot: RiskSnapshotEntity): Long

    @Query("SELECT * FROM risk_snapshots WHERE timestamp >= :since ORDER BY timestamp ASC")
    fun getLast30Days(since: Long): Flow<List<RiskSnapshotEntity>>

    @Query("SELECT * FROM risk_snapshots ORDER BY timestamp DESC LIMIT 30")
    suspend fun getRecent30(): List<RiskSnapshotEntity>

    @Query("DELETE FROM risk_snapshots WHERE timestamp < :ts")
    suspend fun deleteOlderThan(ts: Long)
}
