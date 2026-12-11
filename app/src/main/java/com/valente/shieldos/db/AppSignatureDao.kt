package com.valente.shieldos.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface AppSignatureDao {
    @Query("SELECT * FROM app_signatures WHERE packageName = :pkg LIMIT 1")
    suspend fun getByPackage(pkg: String): AppSignatureEntity?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(entity: AppSignatureEntity)

    @Query("DELETE FROM app_signatures")
    suspend fun clearAll()
}
