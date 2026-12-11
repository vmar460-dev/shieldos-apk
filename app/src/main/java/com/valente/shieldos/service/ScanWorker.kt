package com.valente.shieldos.service

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.work.*
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.core.ModeManager
import com.valente.shieldos.detection.ThreatScanner
import com.valente.shieldos.db.RiskSnapshotEntity
import com.valente.shieldos.model.Threat
import com.valente.shieldos.model.ThreatSeverity
import com.valente.shieldos.repository.ThreatRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

class ScanWorker(
    private val appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        return try {
            val app = appContext.applicationContext as ShieldOSApplication
            // db enables the signing-integrity scan (uses runBlocking — fine on a worker thread)
            val scanner = ThreatScanner(appContext, app.database)
            val threats = withContext(Dispatchers.IO) { scanner.runFullScan() }

            app.repository.upsertThreats(threats)

            val criticalCount = threats.count { it.severity == ThreatSeverity.CRITICAL }
            val highCount = threats.count { it.severity == ThreatSeverity.HIGH }

            recordRiskSnapshot(app, threats)

            if (criticalCount > 0 || highCount > 0) {
                sendThreatNotification(criticalCount, highCount)
            }

            Result.success(
                workDataOf(
                    "threats_found" to threats.size,
                    "critical" to criticalCount
                )
            )
        } catch (e: Exception) {
            Result.retry()
        }
    }

    private fun sendThreatNotification(critical: Int, high: Int) {
        val openIntent = PendingIntent.getActivity(
            appContext, 0,
            Intent(appContext, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val text = buildString {
            if (critical > 0) append("$critical CRITICAL  ")
            if (high > 0) append("$high HIGH")
        }

        val notification = NotificationCompat.Builder(appContext, ShieldOSApplication.CHANNEL_THREATS)
            .setContentTitle("Threats Detected!")
            .setContentText(text.trim())
            .setSmallIcon(R.drawable.ic_threat)
            .setContentIntent(openIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()

        try {
            NotificationManagerCompat.from(appContext).notify(2001, notification)
        } catch (e: SecurityException) { /* POST_NOTIFICATIONS not granted */ }
    }

    companion object {
        private const val WORK_NAME = "shield_periodic_scan"
        private const val SNAPSHOT_RETENTION_MS = 90L * 24 * 60 * 60 * 1000

        /** Stores a risk-score data point for the timeline chart. Never throws. */
        suspend fun recordRiskSnapshot(app: ShieldOSApplication, threats: List<Threat>) {
            try {
                val criticalCount = threats.count { it.severity == ThreatSeverity.CRITICAL }
                val highCount = threats.count { it.severity == ThreatSeverity.HIGH }
                val mediumCount = threats.count { it.severity == ThreatSeverity.MEDIUM }
                val riskScore = minOf(100, criticalCount * 40 + highCount * 20 + mediumCount * 10)
                val acknowledged = try {
                    app.database.threatDao().getAcknowledgedCount()
                } catch (e: Exception) {
                    0
                }
                val dao = app.database.riskSnapshotDao()
                dao.insert(
                    RiskSnapshotEntity(
                        riskScore = riskScore,
                        activeThreats = threats.size,
                        acknowledgedThreats = acknowledged
                    )
                )
                dao.deleteOlderThan(System.currentTimeMillis() - SNAPSHOT_RETENTION_MS)
            } catch (e: Exception) { /* timeline is best-effort */ }
        }

        fun schedule(context: Context) {
            val modeManager = ModeManager(context)
            val prefs = context.getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
            val batterySaverOn = prefs.getBoolean("battery_saver_mode", false)
            val baseInterval = modeManager.getScanIntervalHours().toLong()
            val intervalHours = if (batterySaverOn) maxOf(baseInterval, 6L) else baseInterval

            val constraints = Constraints.Builder()
                .setRequiresBatteryNotLow(true)
                .build()

            val request = PeriodicWorkRequestBuilder<ScanWorker>(intervalHours, TimeUnit.HOURS)
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
                .build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request
            )
        }

        fun runNow(context: Context) {
            val request = OneTimeWorkRequestBuilder<ScanWorker>().build()
            WorkManager.getInstance(context).enqueue(request)
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
        }
    }
}
