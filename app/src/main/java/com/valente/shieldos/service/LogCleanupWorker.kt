package com.valente.shieldos.service

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.valente.shieldos.db.ThreatDatabase
import java.util.concurrent.TimeUnit

/**
 * Runs daily to purge old log entries, enforcing the user's chosen log-retention window.
 * Scheduled once from ShieldOSApplication.onCreate().
 */
class LogCleanupWorker(
    private val ctx: Context,
    params: WorkerParameters
) : CoroutineWorker(ctx, params) {

    override suspend fun doWork(): Result {
        return try {
            val prefs = ctx.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
            val retentionDays = prefs.getInt("log_retention_days", 7)

            // -1 means "Forever" — skip cleanup
            if (retentionDays < 0) return Result.success()

            val cutoff = System.currentTimeMillis() - retentionDays * 24L * 60 * 60 * 1000

            val db = ThreatDatabase.getDatabase(ctx)

            // Purge old network events
            db.networkEventDao().deleteOlderThan(cutoff)

            // Purge old blocked DNS queries
            db.blockedQueryDao().deleteOlderThan(cutoff)

            // Purge old access logs
            db.accessLogDao().deleteOlderThan(cutoff)

            // Purge acknowledged threats older than 30 days (regardless of log_retention_days)
            val threatCutoff = System.currentTimeMillis() - 30L * 24 * 60 * 60 * 1000
            db.threatDao().deleteAcknowledgedOlderThan(threatCutoff)

            Result.success()
        } catch (e: Exception) {
            Result.retry()
        }
    }

    companion object {
        private const val WORK_NAME = "log_cleanup_daily"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<LogCleanupWorker>(1, TimeUnit.DAYS)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }
    }
}
