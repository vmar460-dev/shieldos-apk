package com.valente.shieldos.repository

import com.valente.shieldos.db.SignatureDao
import com.valente.shieldos.db.ThreatDao
import com.valente.shieldos.db.ThreatEntity
import com.valente.shieldos.model.Threat
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

class ThreatRepository(
    private val threatDao: ThreatDao,
    private val signatureDao: SignatureDao
) {

    val allThreats: Flow<List<Threat>> = threatDao.getAllThreats()
        .map { list -> list.map { Threat.fromEntity(it) } }

    val activeThreats: Flow<List<Threat>> = threatDao.getActiveThreats()
        .map { list -> list.map { Threat.fromEntity(it) } }

    val activeThreatCount: Flow<Int> = threatDao.getActiveThreatCount()

    val acknowledgedThreats: Flow<List<Threat>> = threatDao.getAcknowledgedThreats()
        .map { list -> list.map { Threat.fromEntity(it) } }

    suspend fun upsertThreats(threats: List<Threat>) {
        // Get all acknowledged (packageName, title) combos so we don't re-surface dismissed threats
        val acknowledgedKeys = threatDao.getAcknowledgedPackageAndTitles()
            .map { it.packageName to it.title }
            .toSet()

        // Also get currently active threats to avoid exact duplicates
        val activeKeys = threatDao.getActivePackageAndTitles()
            .map { it.packageName to it.title }
            .toSet()

        val toInsert = threats
            .map { it.toEntity() }
            .filter { entity ->
                val key = entity.packageName to entity.title
                key !in acknowledgedKeys && key !in activeKeys
            }

        if (toInsert.isNotEmpty()) {
            threatDao.insertAll(toInsert)
        }
    }

    suspend fun acknowledgeByPackage(packageName: String) {
        threatDao.acknowledgeAllByPackage(packageName, System.currentTimeMillis())
    }

    suspend fun upsert(threat: Threat) {
        threatDao.insert(threat.toEntity())
    }

    suspend fun acknowledge(id: Long) {
        threatDao.acknowledge(id)
    }

    suspend fun acknowledgeAll() {
        // Stamp the dismissal time so these show up correctly in history
        threatDao.acknowledgeAllWithTimestamp(System.currentTimeMillis())
    }

    suspend fun acknowledgeThreat(id: Long) {
        threatDao.acknowledgeWithTimestamp(id, System.currentTimeMillis())
    }

    suspend fun restoreThreat(id: Long) {
        threatDao.unacknowledge(id)
    }

    suspend fun deleteAcknowledged() {
        threatDao.deleteAcknowledged()
    }

    suspend fun deleteAll() {
        threatDao.deleteAll()
    }

    suspend fun getSignatureCount(): Int = signatureDao.getCount()

    /** One-shot (non-flow) query of all threats for report generation. */
    suspend fun getAllThreatsOnce(): List<Threat> =
        threatDao.getAllThreatsOnce().map { Threat.fromEntity(it) }
}
