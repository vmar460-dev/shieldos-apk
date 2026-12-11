package com.valente.shieldos.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.valente.shieldos.detection.MalwareSignatures
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

@Database(
    entities = [ThreatEntity::class, SignatureEntity::class],
    version = 2,
    exportSchema = true
)
abstract class ThreatDatabase : RoomDatabase() {

    abstract fun threatDao(): ThreatDao
    abstract fun signatureDao(): SignatureDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(database: SupportSQLiteDatabase) {
                database.execSQL("ALTER TABLE threats ADD COLUMN acknowledgedAt INTEGER")
            }
        }

        @Volatile
        private var INSTANCE: ThreatDatabase? = null

        fun getDatabase(context: Context): ThreatDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    ThreatDatabase::class.java,
                    "shield_database"
                )
                    .addCallback(object : Callback() {
                        override fun onCreate(db: SupportSQLiteDatabase) {
                            super.onCreate(db)
                            // Pre-populate signatures on first create
                            INSTANCE?.let { database ->
                                CoroutineScope(Dispatchers.IO).launch {
                                    populateSignatures(database.signatureDao())
                                }
                            }
                        }
                    })
                    .addMigrations(MIGRATION_1_2)
                    .build()
                INSTANCE = instance
                // Pre-populate immediately if first time
                CoroutineScope(Dispatchers.IO).launch {
                    populateSignatures(instance.signatureDao())
                }
                instance
            }
        }

        private suspend fun populateSignatures(dao: SignatureDao) {
            if (dao.getCount() > 0) return
            val entities = MalwareSignatures.KNOWN_MALWARE.map { sig ->
                SignatureEntity(
                    packageName = sig.packageName,
                    malwareName = sig.malwareName,
                    family = sig.family,
                    severityLevel = sig.severityLevel
                )
            }
            dao.insertAll(entities)
        }
    }
}
