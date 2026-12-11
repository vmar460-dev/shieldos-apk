# ShieldOS v3.1.0 — Bundle Tor Directly (no Orbot required)

## Project Location
/home/vm/Proyectos/shieldos-apk

## Build & CI Commands
```bash
./gradlew assembleRelease --no-daemon 2>&1 | tail -60
gh run watch $(gh run list --repo vmar460-dev/shieldos-apk --limit 1 --json databaseId -q '.[0].databaseId') --repo vmar460-dev/shieldos-apk --exit-status
gh run download <id> --repo vmar460-dev/shieldos-apk --name TemplarShield-apk --dir /home/vm/Downloads/shieldos-v23
find /home/vm/Downloads/shieldos-v23 -name '*.apk' -type f -exec ls -lh {} \;
```

## Package: com.valente.shieldos | Min SDK 26, Target 35

## Critical Rules
- isMinifyEnabled = false (do NOT change, EVER)
- isShrinkResources = false (do NOT change, EVER)
- Do NOT change .github/workflows/build.yml
- Run ./gradlew assembleRelease locally before committing
- Fix ALL compilation errors before git push

## Goal
Bundle Tor into the APK so it works without Orbot. When user enables "Tor Routing" in Settings:
1. App starts its own embedded Tor process
2. Waits for SOCKS5 on 127.0.0.1:9050
3. Shows bootstrap progress in notification and dialog
4. No "Install Orbot" dialog

## Success Criteria
1. `./gradlew assembleRelease` exits 0
2. versionCode=23, versionName="3.1.0"
3. git commit + push (CI builds and signs)

---

## STEP 1: Bump version in app/build.gradle.kts
Change versionCode = 22 to versionCode = 23
Change versionName = "3.0.4" to versionName = "3.1.0"

---

## STEP 2: Try Guardian Project Maven library

In settings.gradle.kts, add inside dependencyResolutionManagement.repositories { }:
  maven { url = uri("https://raw.githubusercontent.com/guardianproject/gpmaven/master") }

In app/build.gradle.kts dependencies block, add:
  implementation("info.guardianproject:tor-android:0.4.8.11")
  implementation("info.guardianproject:jtorctl:0.4.5.7")

Test resolution:
  ./gradlew dependencies --configuration releaseRuntimeClasspath 2>&1 | grep -E "(tor|guardian|FAILED|ERROR|Could not)" | head -20

If library resolves → create TorManager.kt using library approach.
If fails → remove those 2 deps (keep/revert maven change), use binary approach.

---

## STEP 3: Create TorManager.kt

Create app/src/main/java/com/valente/shieldos/network/TorManager.kt

### If using BINARY approach (no library):

```kotlin
package com.valente.shieldos.network

import android.content.Context
import android.util.Log
import kotlinx.coroutines.*
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

object TorManager {
    private const val TAG = "TorManager"
    const val SOCKS_PORT = 9050
    const val CONTROL_PORT = 9051

    @Volatile var isRunning = false
        private set
    @Volatile var bootstrapPercent = 0
        private set
    @Volatile var statusMessage = "Not started"
        private set

    private var torProcess: Process? = null

    var onBootstrapProgress: ((Int, String) -> Unit)? = null
    var onReady: (() -> Unit)? = null
    var onError: ((String) -> Unit)? = null

    fun isRunning() = isRunning

    fun start(context: Context, scope: CoroutineScope) {
        if (isRunning) { onReady?.invoke(); return }
        scope.launch(Dispatchers.IO) {
            try { startTorProcess(context) }
            catch (e: Exception) {
                Log.e(TAG, "Tor start failed", e)
                withContext(Dispatchers.Main) { onError?.invoke(e.message ?: "Unknown error") }
            }
        }
    }

    fun stop() {
        try { torProcess?.destroy() } catch (e: Exception) { /* ignore */ }
        torProcess = null
        isRunning = false
        bootstrapPercent = 0
        statusMessage = "Stopped"
    }

    private suspend fun startTorProcess(context: Context) {
        updateProgress(5, "Extracting Tor...")
        val torBin = extractTorBinary(context)
        if (torBin == null) {
            withContext(Dispatchers.Main) {
                onError?.invoke("Tor binary not bundled. Install Orbot for Tor routing.")
            }
            return
        }

        val dataDir = context.getDir("tor_data", Context.MODE_PRIVATE)
        val torrcFile = File(dataDir, "torrc")
        torrcFile.writeText("""
            SocksPort $SOCKS_PORT
            ControlPort $CONTROL_PORT
            DataDirectory ${dataDir.absolutePath}
            Log notice stdout
            CookieAuthentication 0
        """.trimIndent())

        updateProgress(10, "Starting Tor process...")
        val pb = ProcessBuilder(torBin.absolutePath, "-f", torrcFile.absolutePath)
            .redirectErrorStream(true)
            .start()
        torProcess = pb

        val reader = pb.inputStream.bufferedReader()
        val deadline = System.currentTimeMillis() + 120_000L

        while (System.currentTimeMillis() < deadline) {
            val line = reader.readLine() ?: break
            Log.d(TAG, "Tor: $line")
            val match = Regex("""Bootstrapped (\d+)%""").find(line)
            if (match != null) {
                val pct = match.groupValues[1].toInt()
                val msg = when {
                    pct < 50 -> "Tor: Connecting ($pct%)"
                    pct < 100 -> "Tor: Routing ($pct%)"
                    else -> "Tor: Connected"
                }
                updateProgress(pct, msg)
                if (pct >= 100) {
                    isRunning = true
                    withContext(Dispatchers.Main) { onReady?.invoke() }
                    return
                }
            }
        }

        // Check if SOCKS5 is up anyway
        try {
            val s = Socket()
            s.connect(InetSocketAddress("127.0.0.1", SOCKS_PORT), 2000)
            s.close()
            isRunning = true
            updateProgress(100, "Tor: Connected")
            withContext(Dispatchers.Main) { onReady?.invoke() }
        } catch (e: Exception) {
            pb.destroy()
            withContext(Dispatchers.Main) { onError?.invoke("Tor failed to bootstrap within 2 minutes") }
        }
    }

    private fun extractTorBinary(context: Context): File? {
        return try {
            val torFile = File(context.filesDir, "tor")
            if (!torFile.exists() || torFile.length() == 0L) {
                context.assets.open("tor").use { input ->
                    torFile.outputStream().use { output -> input.copyTo(output) }
                }
                torFile.setExecutable(true, true)
            }
            if (torFile.exists() && torFile.length() > 0) torFile else null
        } catch (e: Exception) {
            Log.e(TAG, "Could not extract tor binary: ${e.message}")
            null
        }
    }

    private suspend fun updateProgress(pct: Int, msg: String) {
        bootstrapPercent = pct
        statusMessage = msg
        withContext(Dispatchers.Main) { onBootstrapProgress?.invoke(pct, msg) }
    }
}
```

---

## STEP 4: Download Tor binary (if using binary approach)

```bash
mkdir -p /home/vm/Proyectos/shieldos-apk/app/src/main/assets

# Try Guardian Project releases
wget -q --timeout=30 "https://github.com/guardianproject/tor-android/releases/download/tor-android-binary-0.4.8.11/tor-arm64-v8a" -O /tmp/tor-arm64 2>&1
file /tmp/tor-arm64 2>/dev/null | head -1

# If that fails, try alternative
wget -q --timeout=30 "https://github.com/guardianproject/tor-android/releases/latest/download/tor-arm64-v8a" -O /tmp/tor-arm64b 2>&1
file /tmp/tor-arm64b 2>/dev/null | head -1

# Check release list
gh release list --repo guardianproject/tor-android 2>/dev/null | head -10

# If a valid ELF binary was downloaded (file shows ELF):
cp /tmp/tor-arm64 /home/vm/Proyectos/shieldos-apk/app/src/main/assets/tor
# If nothing downloaded, that's OK - TorManager will show graceful error
```

---

## STEP 5: Update SettingsActivity.kt

Add these imports if not present:
  import com.valente.shieldos.network.TorManager
  import androidx.lifecycle.lifecycleScope

Replace the Tor listener block. Find this in setupV4Listeners():
  "// Tor: needs Orbot"
  binding.switchTorRouting.setOnCheckedChangeListener { _, isChecked ->
  ... (whole block up to closing })

Replace with:
```kotlin
// Tor: bundled directly
binding.switchTorRouting.setOnCheckedChangeListener { _, isChecked ->
    if (isLoadingSettings) return@setOnCheckedChangeListener
    if (isChecked) {
        prefs.edit().putBoolean("tor_routing_enabled", true).apply()
        val dialog = androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Starting Tor")
            .setMessage("Connecting to the Tor network...\nThis may take 30-60 seconds on first run.")
            .setCancelable(false)
            .create()
        dialog.show()
        TorManager.onBootstrapProgress = { pct, msg ->
            runOnUiThread {
                try { dialog.setMessage("$msg\n$pct%") } catch (e: Exception) { /* ignore */ }
            }
        }
        TorManager.onReady = {
            TorManager.onReady = null; TorManager.onError = null; TorManager.onBootstrapProgress = null
            runOnUiThread {
                try { dialog.dismiss() } catch (e: Exception) { /* ignore */ }
                Toast.makeText(this, "Tor connected", Toast.LENGTH_SHORT).show()
            }
        }
        TorManager.onError = { msg ->
            TorManager.onReady = null; TorManager.onError = null; TorManager.onBootstrapProgress = null
            runOnUiThread {
                try { dialog.dismiss() } catch (e: Exception) { /* ignore */ }
                isLoadingSettings = true
                binding.switchTorRouting.isChecked = false
                isLoadingSettings = false
                prefs.edit().putBoolean("tor_routing_enabled", false).apply()
                try {
                    androidx.appcompat.app.AlertDialog.Builder(this)
                        .setTitle("Tor Failed")
                        .setMessage(msg)
                        .setPositiveButton("OK", null).show()
                } catch (e: Exception) { /* ignore */ }
            }
        }
        TorManager.start(this, lifecycleScope)
    } else {
        prefs.edit().putBoolean("tor_routing_enabled", false).apply()
        TorManager.stop()
    }
}
```

---

## STEP 6: Update NetworkMonitorService.kt buildNotification()

Add import at top of NetworkMonitorService.kt:
  import com.valente.shieldos.network.TorManager

In buildNotification(), find:
  val torActive = prefs.getBoolean("tor_routing_enabled", false) && isOrbotInstalled()

Replace with:
  val torEnabled = prefs.getBoolean("tor_routing_enabled", false)
  val torActive = torEnabled

Find:
  if (torActive) features.insert(0, "Tor • ")

Replace with:
```kotlin
if (torEnabled) {
    val torLabel = when {
        TorManager.isRunning() -> "Tor Connected"
        TorManager.bootstrapPercent > 0 -> "Tor ${TorManager.bootstrapPercent}%"
        else -> "Tor Starting"
    }
    features.insert(0, "$torLabel • ")
}
```

---

## STEP 7: Build, commit, push

```bash
cd /home/vm/Proyectos/shieldos-apk
./gradlew assembleRelease --no-daemon 2>&1 | tail -40
# If BUILD SUCCESSFUL:
git add -A
git commit -m "feat: v3.1.0 - bundle Tor directly, works without Orbot"
git push origin main
```

---

## PITFALLS
- lifecycleScope: import `androidx.lifecycle.lifecycleScope` (already a dep)
- TorManager.bootstrapPercent is @Volatile var - access directly as TorManager.bootstrapPercent
- If tor binary download fails → extractTorBinary returns null → graceful error message shown → acceptable
- If library approach used but class reflection fails → still falls through to error message
- Do NOT change isMinifyEnabled or isShrinkResources
- Do NOT change .github/workflows/build.yml
