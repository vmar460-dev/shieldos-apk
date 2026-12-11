package com.valente.shieldos.ui.access

import android.Manifest
import android.app.AppOpsManager
import android.app.Application
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.valente.shieldos.ShieldOSApplication
import com.valente.shieldos.db.AccessLogEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class AccessLogViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as ShieldOSApplication

    val accessLogs: StateFlow<List<AccessLogEntity>> = app.database.accessLogDao().getAll()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    /**
     * Snapshots which installed apps currently hold camera / microphone access
     * (permission granted and app-op MODE_ALLOWED) and stores it in access_logs.
     */
    fun loadAccessLogs(ctx: Context) {
        val appContext = ctx.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val pm = appContext.packageManager
                val appOps = appContext.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
                    ?: return@launch
                val packages = try {
                    pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
                } catch (e: Exception) {
                    emptyList()
                }

                val now = System.currentTimeMillis()
                val logs = mutableListOf<AccessLogEntity>()
                for (pkg in packages) {
                    val info = pkg.applicationInfo ?: continue
                    val label = try {
                        pm.getApplicationLabel(info).toString()
                    } catch (e: Exception) {
                        pkg.packageName
                    }
                    for ((permission, op, type) in OPS) {
                        if (!hasGranted(pkg, permission)) continue
                        if (isOpAllowed(appOps, op, info.uid, pkg.packageName)) {
                            logs += AccessLogEntity(
                                appPackage = pkg.packageName,
                                appName = label,
                                opType = type,
                                timestamp = now
                            )
                        }
                    }
                }
                app.database.accessLogDao().replaceAll(logs)
            } catch (e: Exception) {
                // Leave the previous snapshot in place
            }
        }
    }

    private fun hasGranted(pkg: PackageInfo, permission: String): Boolean {
        val requested = pkg.requestedPermissions ?: return false
        val flags = pkg.requestedPermissionsFlags ?: return false
        val index = requested.indexOf(permission)
        return index >= 0 && index < flags.size &&
            flags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
    }

    @Suppress("DEPRECATION")
    private fun isOpAllowed(appOps: AppOpsManager, op: String, uid: Int, pkg: String): Boolean = try {
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(op, uid, pkg)
        } else {
            appOps.checkOpNoThrow(op, uid, pkg)
        }
        // MODE_FOREGROUND (4) = allowed "only while in use", which still counts as access
        mode == AppOpsManager.MODE_ALLOWED || mode == 4
    } catch (e: Exception) {
        false
    }

    private companion object {
        val OPS = listOf(
            Triple(Manifest.permission.CAMERA, "android:camera", "CAMERA"),
            Triple(Manifest.permission.RECORD_AUDIO, "android:record_audio", "MIC")
        )
    }
}
