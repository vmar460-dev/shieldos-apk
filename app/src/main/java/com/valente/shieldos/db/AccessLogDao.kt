package com.valente.shieldos.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
interface AccessLogDao {

    @Insert
    suspend fun insert(log: AccessLogEntity): Long

    @Insert
    suspend fun insertAll(logs: List<AccessLogEntity>)

    @Query("SELECT * FROM access_logs ORDER BY appName COLLATE NOCASE ASC, opType ASC")
    fun getAll(): Flow<List<AccessLogEntity>>

    @Query("SELECT * FROM access_logs WHERE opType = :opType ORDER BY appName COLLATE NOCASE ASC")
    fun getByType(opType: String): Flow<List<AccessLogEntity>>

    @Query("DELETE FROM access_logs WHERE timestamp < :ts")
    suspend fun deleteOlderThan(ts: Long)

    @Query("DELETE FROM access_logs")
    suspend fun deleteAll()

    /** Replace the whole table with a fresh snapshot so re-scans don't pile up duplicates. */
    @Transaction
    suspend fun replaceAll(logs: List<AccessLogEntity>) {
        deleteAll()
        insertAll(logs)
    }
}
