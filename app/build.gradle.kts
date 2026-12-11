plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.google.devtools.ksp")
}

android {
    namespace = "com.valente.shieldos"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.valente.shieldos"
        minSdk = 26
        targetSdk = 35
        versionCode = 33
        versionName = "10.0.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ksp {
            arg("room.schemaLocation", "$projectDir/schemas")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
        }
        debug {
            // applicationIdSuffix = ".debug"  // removed so release APK upgrades cleanly
            isDebuggable = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        viewBinding = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
    }
}

dependencies {
    // Core
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("com.google.android.material:material:1.11.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.activity:activity-ktx:1.8.2")
    implementation("androidx.fragment:fragment-ktx:1.6.2")

    // Navigation
    implementation("androidx.navigation:navigation-fragment-ktx:2.7.6")
    implementation("androidx.navigation:navigation-ui-ktx:2.7.6")

    // Lifecycle / ViewModel / Flow
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.7.0")
    implementation("androidx.lifecycle:lifecycle-livedata-ktx:2.7.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.7.0")
    implementation("androidx.lifecycle:lifecycle-service:2.7.0")

    // WorkManager
    implementation("androidx.work:work-runtime-ktx:2.9.0")

    // Room
    implementation("androidx.room:room-runtime:2.6.1")
    implementation("androidx.room:room-ktx:2.6.1")
    ksp("androidx.room:room-compiler:2.6.1")

    // Preferences
    implementation("androidx.preference:preference-ktx:1.2.1")

    // Coroutines
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")

    // RecyclerView
    implementation("androidx.recyclerview:recyclerview:1.3.2")

    // OkHttp for DoH (DNS over HTTPS)
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    // v3.0: post-quantum crypto + encrypted prefs
    implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
    implementation("androidx.security:security-crypto:1.0.0")

    // Embedded Tor
    implementation("info.guardianproject:tor-android:0.4.8.11")
    implementation("info.guardianproject:jtorctl:0.4.5.7")

    // WireGuard tunnel (Cloudflare WARP)
    implementation("com.wireguard.android:tunnel:1.0.20230706")

    // ViewPager2 (onboarding flow)
    implementation("androidx.viewpager2:viewpager2:1.0.0")

    // Play Integrity API (v7.0.0 — device attestation)
    implementation("com.google.android.play:integrity:1.3.0")
    // Task.await() coroutine extension (needed for Play Integrity)
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.7.3")

    // v10.0.0: EXIF metadata scrubbing for export
    implementation("androidx.exifinterface:exifinterface:1.3.7")

    // Test
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.1.5")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.5.1")
}
