# Templar Shield v9.0.0 — Security Expert Upgrade Task

## Goal
Implement 10 expert-recommended security features for version 9.0.0, bump versionCode to 32 and versionName to 9.0.0, compile-verify, commit, and push.

## Project
- Package: `com.valente.shieldos`
- Min SDK: 26, Target SDK: 35, Kotlin 1.9.22
- Root: `/home/vm/Proyectos/shieldos-apk`
- Build: `./gradlew assembleRelease`
- Do NOT change `.github/workflows/build.yml`
- `isMinifyEnabled = false` — NEVER change this
- Room DB currently at version 6 — do NOT bump version (no new tables/columns needed)
- Do NOT use signingConfigs in build.gradle.kts

## Success Criteria
1. `versionCode = 32` and `versionName = "9.0.0"` in `app/build.gradle.kts`
2. All 10 features implemented (see below)
3. `./gradlew compileReleaseKotlin` passes with no errors
4. Git commit with message: `feat: v9.0.0 - expert security analyst upgrades: SELinux monitor, ART hook detector, native lib injection scanner, verified boot watcher, supply chain CVE scanner, thermal side-channel detector`
5. Git push to origin/main

## Architecture
- `ThreatScanner` in `detection/ThreatScanner.kt` — add scanning methods, call from `runFullScan()`
- `ScanWorker` in `service/ScanWorker.kt` — add scanning methods, call from `doWork()`
- `IntegrityChecker` in `service/IntegrityChecker.kt` — add StrongBox attestation drift detector
- Threat model: `model/Threat.kt` — ThreatSeverity: LOW, MEDIUM, HIGH, CRITICAL
- Use `safeScan { }` wrapper when adding to ThreatScanner.runFullScan()

## 10 Features to Implement

### Feature 1: SELinux Policy Monitor (CRITICAL threat)
- Location: `ThreatScanner` — new method `scanSELinux()`
- Read `/sys/fs/selinux/enforce` — if content is "0", SELinux is permissive -> CRITICAL threat
- Use `FileObserver` on `/sys/fs/selinux` to detect policy changes
- Create a companion object or service-level `SELinuxWatcher` that starts FileObserver
- Flag if SELinux is permissive OR policy changed since boot
- Add to `runFullScan()` via `safeScan { scanSELinux() }`
- Threat: packageName="android", appName="SELinux Policy", severity=CRITICAL

### Feature 2: Native Library Injection Scanner (CRITICAL threat)
- Location: `ScanWorker` — new method `scanNativeLibInjection()`
- Read `/proc/self/maps`, parse lines ending in `.so`
- Get expected libs from `PackageManager.getApplicationInfo(packageName, 0).nativeLibraryDir`
- Known malicious libs: `frida-agent`, `frida-gadget`, `xposed`, `substrate`
- Flag unknown injected libraries
- Add to `doWork()` extra scans list
- Threat: packageName=appContext.packageName, appName="Native Library", severity=CRITICAL

### Feature 3: StrongBox Attestation Drift Detector (HIGH threat)
- Location: `IntegrityChecker.kt` — new method `checkStrongBoxAttestation()`
- Use `KeyPairGenerator` with `setAttestationChallenge(ByteArray(32).also { SecureRandom().nextBytes(it) })`
- Key provider: `AndroidKeyStore`, algorithm: `EC`
- Build `KeyGenParameterSpec` with `KeyProperties.PURPOSE_SIGN` and attestation challenge
- Verify cert chain: load `KeyStore("AndroidKeyStore")`, get `getCertificateChain("templar_attest_key")`
- If chain length < 2 or any exception -> flag as software fallback: HIGH threat
- If `isStrongBoxBacked` is false -> HIGH threat
- Call from wherever IntegrityChecker is invoked (look at the existing code)
- Threat: packageName=context.packageName, severity=HIGH

### Feature 4: Verified Boot Continuous Watcher (CRITICAL threat)
- Location: `ThreatScanner` — new method `scanVerifiedBoot()`
- Read `android.os.Build.VERSION.SDK_INT` and use `SystemProperties` via reflection:
  val cls = Class.forName("android.os.SystemProperties")
  val get = cls.getMethod("get", String::class.java, String::class.java)
  val verifiedBootState = get.invoke(null, "ro.boot.verifiedbootstate", "unknown") as String
  val flashLocked = get.invoke(null, "ro.boot.flash.locked", "1") as String
- If verifiedBootState != "green" OR flashLocked == "0" -> CRITICAL threat
- Also check `android.os.Build.TAGS` for "test-keys"
- Add to `runFullScan()` via `safeScan { scanVerifiedBoot() }`
- Threat: packageName="android", appName="Verified Boot", severity=CRITICAL

### Feature 5: Supply Chain Library CVE Scanner (HIGH threat)
- Location: `ScanWorker` — new method `scanSupplyChainCVEs()`
- Maintain a Map of vulnerable library patterns:
  "libwebp.so" -> "CVE-2023-4863 (libwebp heap overflow, CVSS 10.0)"
  "libpng.so" -> "CVE-2019-7317 (libpng use-after-free)"
  "libssl.so.1.0" -> "CVE-2022-0778 (OpenSSL 1.0 infinite loop)"
  "libcrypto.so.1.0" -> "CVE-2022-0778 (OpenSSL 1.0 DoS)"
  "libc++_shared.so" -> "CVE-2021-0961 (Android libc++ overflow)"
- Read `/proc/self/maps`, find all `.so` files loaded
- For each CVE pattern: if any mapped lib path contains the pattern key -> HIGH threat
- Add to `doWork()` extra scans list
- Threat: packageName=appContext.packageName, severity=HIGH

### Feature 6: ART Hook Detector (CRITICAL threat)
- Location: `ScanWorker` — new method `scanARTHooks()`
- Read `/proc/self/maps` and check for: frida-gadget.so, frida-agent, substrate.so, xposed, zygisk
- Also read `/proc/1/maps` for zygote modifications (may throw SecurityException — catch it)
- If any found -> CRITICAL threat
- Add to `doWork()` extra scans list
- Threat: packageName=appContext.packageName, severity=CRITICAL

### Feature 7: Multiple User / Profile Cloning Detector (HIGH threat)
- Location: `ThreatScanner` — new method `scanUserProfileCloning()`
- Use `UserManager.getUserProfiles()` to get current profiles
- Baseline stored in SharedPreferences as a count: `user_profile_baseline_count`
- If current count > baseline -> HIGH threat (new profile detected)
- Save current count back to SharedPreferences on each run
- Add to `runFullScan()` via `safeScan { scanUserProfileCloning() }`
- Threat: packageName="android", appName="User Profiles", severity=HIGH

### Feature 8: Obfuscated Payload Scanner (MEDIUM threat)
- Location: `ScanWorker` — new method `scanObfuscatedPayloads()`
- For each installed APK:
  - Skip system apps, skip our own package
  - Open APK as ZipFile
  - For each entry in assets/ or res/: if size > 10240
  - Compute Shannon entropy: read bytes, count frequency, -sum(p * log2(p))
  - If entropy > 7.5 -> MEDIUM threat
  - Limit to 20 apps, skip if ZipFile fails
- Add to `doWork()` extra scans list
- Threat: packageName=pkg, severity=MEDIUM

### Feature 9: Thermal/CPU Side-Channel Detector (MEDIUM threat)
- Location: `ScanWorker` — new method `scanThermalSideChannel()`
- API 31+ only: use `(context.getSystemService(Context.POWER_SERVICE) as PowerManager).getThermalHeadroom(1)`
- If headroom < 0.3 and screen is off (not interactive) -> suspicious
- Flag if thermal stress when screen off
- Add to `doWork()` extra scans list
- Threat: packageName=appContext.packageName, appName="System", severity=MEDIUM

### Feature 10: Network Namespace Verification (HIGH threat)
- Location: `ThreatScanner` — new method `scanNetworkNamespaceBypass()`
- Use `ConnectivityManager` to check if VPN is active
- If VPN is active, check if any non-VPN network also has INTERNET capability
- If non-VPN network with INTERNET found when VPN is active -> HIGH threat (possible bypass)
- Add to `runFullScan()` via `safeScan { scanNetworkNamespaceBypass() }`
- Threat: packageName="android", appName="Network", severity=HIGH

## Version Bump
In `app/build.gradle.kts`:
versionCode = 32
versionName = "9.0.0"

## Commit Message (use exactly)
feat: v9.0.0 - expert security analyst upgrades: SELinux monitor, ART hook detector, native lib injection scanner, verified boot watcher, supply chain CVE scanner, thermal side-channel detector

## Important Notes
- Always use try/catch around any file reads or system calls
- Never let one scanner crash the whole scan
- For /proc/self/maps reads: use BufferedReader(FileReader("/proc/self/maps"))
- Shannon entropy: for each byte value count occurrences, p = count/total, entropy = -sum(p * log2(p)) for p > 0
- For FileObserver: use the deprecated constructor on API < 29, the File constructor on API 29+
- Do NOT add new Room DB tables
- After implementing all features, run: ./gradlew compileReleaseKotlin
- Fix any compilation errors before committing
- After successful compile, commit and push
