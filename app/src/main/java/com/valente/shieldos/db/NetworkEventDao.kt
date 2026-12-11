package com.valente.shieldos.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface NetworkEventDao {

    @Insert
    suspend fun insert(event: NetworkEventEntity): Long

    @Query("SELECT * FROM network_events ORDER BY timestamp DESC LIMIT :limit")
    fun getRecent(limit: Int = 100): Flow<List<NetworkEventEntity>>

    @Query("SELECT * FROM network_events WHERE flagged = 1 ORDER BY timestamp DESC")
    fun getFlagged(): Flow<List<NetworkEventEntity>>

    @Query("DELETE FROM network_events WHERE timestamp < :ts")
    suspend fun deleteOlderThan(ts: Long)

    @Query("DELETE FROM network_events")
    suspend fun deleteAll()

    @Query("SELECT COUNT(*) FROM network_events WHERE appPackage = :pkg AND destIp = :ip AND timestamp >= :since")
    suspend fun countRecentConnections(pkg: String, ip: String, since: Long): Int

    @Query("SELECT * FROM network_events ORDER BY timestamp DESC LIMIT :limit")
    suspend fun getRecentSync(limit: Int): List<NetworkEventEntity>
}
