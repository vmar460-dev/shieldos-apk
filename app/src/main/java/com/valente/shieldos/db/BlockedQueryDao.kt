package com.valente.shieldos.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface BlockedQueryDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: BlockedQueryEntity)

    @Query("SELECT COUNT(*) FROM blocked_queries WHERE timestamp >= :sinceMs")
    suspend fun countSince(sinceMs: Long): Int

    @Query("SELECT COUNT(*) FROM blocked_queries WHERE timestamp >= :startOfDay")
    suspend fun countToday(startOfDay: Long): Int

    @Query("SELECT * FROM blocked_queries ORDER BY timestamp DESC LIMIT :limit")
    suspend fun getRecent(limit: Int): List<BlockedQueryEntity>

    @Query("DELETE FROM blocked_queries WHERE timestamp < :beforeMs")
    suspend fun deleteOlderThan(beforeMs: Long)
}
