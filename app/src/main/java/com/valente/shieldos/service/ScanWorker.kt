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
import com.valente.shieldos.model.ThreatSeverity
import com.valente.shieldos.repository.ThreatRepository
import java.util.concurrent.TimeUnit

class ScanWorker(
    private val appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        return try {
            val scanner = ThreatScanner(appContext)
            val threats = scanner.runFullScan()

            val app = appContext as ShieldOSApplication
            app.repository.upsertThreats(threats)

            val criticalCount = threats.count { it.severity == ThreatSeverity.CRITICAL }
            val highCount = threats.count { it.severity == ThreatSeverity.HIGH }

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

        fun schedule(context: Context) {
            val modeManager = ModeManager(context)
            val intervalHours = modeManager.getScanIntervalHours().toLong()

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
