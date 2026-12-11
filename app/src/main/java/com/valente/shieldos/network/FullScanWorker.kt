package com.valente.shieldos.network

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.work.*
import com.valente.shieldos.MainActivity
import com.valente.shieldos.R
import com.valente.shieldos.detection.ThreatScanner
import java.util.concurrent.TimeUnit

class FullScanWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    companion object {
        const val WORK_NAME = "full_scan_weekly"
        const val CHANNEL_ID = "full_scan_channel"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<FullScanWorker>(7, TimeUnit.DAYS).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME, ExistingPeriodicWorkPolicy.KEEP, request
            )
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
        }
    }

    override suspend fun doWork(): Result {
        return try {
            val db = (applicationContext as? com.valente.shieldos.ShieldOSApplication)?.database
            val scanner = ThreatScanner(applicationContext, db)
            val threats = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { scanner.runFullScan() }
            showResultNotification(threats.size)
            Result.success()
        } catch (e: Exception) {
            Result.retry()
        }
    }

    private fun showResultNotification(threatCount: Int) {
        val nm = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL_ID, "Full Scan Results", NotificationManager.IMPORTANCE_DEFAULT)
            nm.createNotificationChannel(ch)
        }
        val intent = Intent(applicationContext, MainActivity::class.java)
        val pi = PendingIntent.getActivity(applicationContext, 0, intent, PendingIntent.FLAG_IMMUTABLE)
        val message = if (threatCount > 0) "Found $threatCount threat(s). Tap to review." else "No threats found. Device is clean."
        val notif = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Weekly Security Scan Complete")
            .setContentText(message)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()
        nm.notify(9001, notif)
    }
}
