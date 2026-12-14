package com.valente.shieldos.db

import androidx.room.*
import kotlinx.coroutines.flow.Flow

/** Lightweight projection used to check for duplicate/acknowledged threats. */
data class PackageTitle(val packageName: String, val title: String)

@Dao
interface ThreatDao {

    @Query("SELECT * FROM threats ORDER BY timestamp DESC")
    suspend fun getAllThreatsOnce(): List<ThreatEntity>

    @Query("SELECT * FROM threats ORDER BY timestamp DESC")
    fun getAllThreats(): Flow<List<ThreatEntity>>

    @Query("SELECT * FROM threats WHERE isAcknowledged = 0 ORDER BY severity DESC, timestamp DESC")
    fun getActiveThreats(): Flow<List<ThreatEntity>>

    @Query("SELECT COUNT(*) FROM threats WHERE isAcknowledged = 0")
    fun getActiveThreatCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM threats WHERE isAcknowledged = 1")
    suspend fun getAcknowledgedCount(): Int

    @Query("SELECT DISTINCT packageName FROM threats WHERE isAcknowledged = 0")
    suspend fun getActiveThreatPackages(): List<String>

    @Query("SELECT * FROM threats WHERE id = :id")
    suspend fun getThreatById(id: Long): ThreatEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(threat: ThreatEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(threats: List<ThreatEntity>)

    @Update
    suspend fun update(threat: ThreatEntity)

    @Query("UPDATE threats SET isAcknowledged = 1 WHERE id = :id")
    suspend fun acknowledge(id: Long)

    @Query("UPDATE threats SET isAcknowledged = 1")
    suspend fun acknowledgeAll()

    @Query("UPDATE threats SET isAcknowledged = 1, acknowledgedAt = :timestamp WHERE id = :id")
    suspend fun acknowledgeWithTimestamp(id: Long, timestamp: Long)

    @Query("UPDATE threats SET isAcknowledged = 1, acknowledgedAt = :timestamp WHERE isAcknowledged = 0")
    suspend fun acknowledgeAllWithTimestamp(timestamp: Long)

    @Query("UPDATE threats SET isAcknowledged = 0, acknowledgedAt = NULL WHERE id = :id")
    suspend fun unacknowledge(id: Long)

    @Query("SELECT * FROM threats WHERE isAcknowledged = 1 ORDER BY acknowledgedAt DESC")
    fun getAcknowledgedThreats(): Flow<List<ThreatEntity>>

    @Delete
    suspend fun delete(threat: ThreatEntity)

    @Query("DELETE FROM threats WHERE isAcknowledged = 1")
    suspend fun deleteAcknowledged()

    @Query("DELETE FROM threats WHERE isAcknowledged = 1 AND acknowledgedAt < :ts")
    suspend fun deleteAcknowledgedOlderThan(ts: Long)

    @Query("UPDATE threats SET isAcknowledged = 1, acknowledgedAt = :timestamp WHERE packageName = :packageName AND isAcknowledged = 0")
    suspend fun acknowledgeAllByPackage(packageName: String, timestamp: Long)

    @Query("SELECT packageName, title FROM threats WHERE isAcknowledged = 1")
    suspend fun getAcknowledgedPackageAndTitles(): List<PackageTitle>

    @Query("SELECT packageName, title FROM threats WHERE isAcknowledged = 0")
    suspend fun getActivePackageAndTitles(): List<PackageTitle>

    @Query("DELETE FROM threats WHERE isAcknowledged = 0 AND timestamp < :ts AND packageName = 'system'")
    suspend fun deleteTransientBefore(ts: Long)

    @Query("DELETE FROM threats")
    suspend fun deleteAll()
}
