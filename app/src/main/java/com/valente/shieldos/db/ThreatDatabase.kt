package com.valente.shieldos.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.valente.shieldos.detection.MalwareSignatures
import com.valente.shieldos.db.BlockedQueryEntity
import com.valente.shieldos.db.BlockedQueryDao
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

@Database(
    entities = [
        ThreatEntity::class,
        SignatureEntity::class,
        NetworkEventEntity::class,
        AccessLogEntity::class,
        RiskSnapshotEntity::class,
        BlockedQueryEntity::class,
        FirewallRuleEntity::class,
        AppSignatureEntity::class
    ],
    version = 6,
    exportSchema = true
)
abstract class ThreatDatabase : RoomDatabase() {

    abstract fun threatDao(): ThreatDao
    abstract fun signatureDao(): SignatureDao
    abstract fun networkEventDao(): NetworkEventDao
    abstract fun accessLogDao(): AccessLogDao
    abstract fun riskSnapshotDao(): RiskSnapshotDao
    abstract fun blockedQueryDao(): BlockedQueryDao
    abstract fun firewallRuleDao(): FirewallRuleDao
    abstract fun appSignatureDao(): AppSignatureDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(database: SupportSQLiteDatabase) {
                database.execSQL("ALTER TABLE threats ADD COLUMN acknowledgedAt INTEGER")
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(database: SupportSQLiteDatabase) {
                database.execSQL("CREATE TABLE IF NOT EXISTS `network_events` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `appPackage` TEXT NOT NULL, `appName` TEXT NOT NULL, `destIp` TEXT NOT NULL, `destPort` INTEGER NOT NULL, `protocol` TEXT NOT NULL, `timestamp` INTEGER NOT NULL, `flagged` INTEGER NOT NULL DEFAULT 0)")
                database.execSQL("CREATE TABLE IF NOT EXISTS `access_logs` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `appPackage` TEXT NOT NULL, `appName` TEXT NOT NULL, `opType` TEXT NOT NULL, `timestamp` INTEGER NOT NULL, `isBackground` INTEGER NOT NULL DEFAULT 0)")
                database.execSQL("CREATE TABLE IF NOT EXISTS `risk_snapshots` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `timestamp` INTEGER NOT NULL, `riskScore` INTEGER NOT NULL, `activeThreats` INTEGER NOT NULL, `acknowledgedThreats` INTEGER NOT NULL)")
            }
        }

        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(database: SupportSQLiteDatabase) {
                database.execSQL("CREATE TABLE IF NOT EXISTS `blocked_queries` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `domain` TEXT NOT NULL, `timestamp` INTEGER NOT NULL, `appPackage` TEXT NOT NULL)")
            }
        }

        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(database: SupportSQLiteDatabase) {
                database.execSQL("""
                    CREATE TABLE IF NOT EXISTS `firewall_rules` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `domain` TEXT NOT NULL DEFAULT '',
                        `category` TEXT NOT NULL DEFAULT '',
                        `ruleType` TEXT NOT NULL DEFAULT 'DOMAIN',
                        `isEnabled` INTEGER NOT NULL DEFAULT 1,
                        `hitCount` INTEGER NOT NULL DEFAULT 0,
                        `createdAt` INTEGER NOT NULL DEFAULT 0
                    )
                """.trimIndent())
            }
        }

        val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(database: SupportSQLiteDatabase) {
                database.execSQL("CREATE TABLE IF NOT EXISTS `app_signatures` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `packageName` TEXT NOT NULL, `certHash` TEXT NOT NULL, `firstSeen` INTEGER NOT NULL)")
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
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5, MIGRATION_5_6)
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
