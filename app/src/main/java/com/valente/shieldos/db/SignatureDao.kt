package com.valente.shieldos.db

import androidx.room.*
import kotlinx.coroutines.flow.Flow

@Dao
interface SignatureDao {

    @Query("SELECT * FROM signatures")
    fun getAllSignatures(): Flow<List<SignatureEntity>>

    @Query("SELECT * FROM signatures")
    suspend fun getAllSignaturesOnce(): List<SignatureEntity>

    @Query("SELECT COUNT(*) FROM signatures")
    suspend fun getCount(): Int

    @Query("SELECT * FROM signatures WHERE packageName = :pkg")
    suspend fun findByPackage(pkg: String): SignatureEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(signatures: List<SignatureEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(signature: SignatureEntity)

    @Delete
    suspend fun delete(signature: SignatureEntity)

    @Query("DELETE FROM signatures")
    suspend fun deleteAll()
}
