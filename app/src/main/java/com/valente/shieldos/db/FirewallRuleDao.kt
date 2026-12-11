package com.valente.shieldos.db

import androidx.room.*
import kotlinx.coroutines.flow.Flow

@Dao
interface FirewallRuleDao {
    @Query("SELECT * FROM firewall_rules ORDER BY createdAt DESC")
    fun getAllRules(): Flow<List<FirewallRuleEntity>>

    @Query("SELECT * FROM firewall_rules WHERE isEnabled = 1")
    suspend fun getActiveRules(): List<FirewallRuleEntity>

    @Query("SELECT * FROM firewall_rules WHERE domain = :domain LIMIT 1")
    suspend fun findByDomain(domain: String): FirewallRuleEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(rule: FirewallRuleEntity): Long

    @Delete
    suspend fun delete(rule: FirewallRuleEntity)

    @Query("UPDATE firewall_rules SET hitCount = hitCount + 1 WHERE id = :id")
    suspend fun incrementHitCount(id: Long)

    @Query("UPDATE firewall_rules SET isEnabled = :enabled WHERE id = :id")
    suspend fun setEnabled(id: Long, enabled: Boolean)

    @Query("DELETE FROM firewall_rules WHERE id = :id")
    suspend fun deleteById(id: Long)
}
