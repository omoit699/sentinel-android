plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "app.sentinel.security"
    compileSdk = 34

    defaultConfig {
        applicationId = "app.sentinel.security"
        minSdk = 26
        targetSdk = 34
        // v0.1.1 is the first hardening update after the published v0.1.0.
        // Never reuse versionCode: Android update flows require monotonic versions.
        versionCode = 2
        versionName = "0.1.1"
    }

    signingConfigs {
        create("release") {
            storeFile = file(System.getenv("SENTINEL_KEYSTORE_PATH") ?: "${rootDir}/sentinel-release.jks")
            storePassword = System.getenv("SENTINEL_STORE_PASSWORD")
            keyAlias = System.getenv("SENTINEL_KEY_ALIAS") ?: "sentinel"
            keyPassword = System.getenv("SENTINEL_KEY_PASSWORD")
        }
    }
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { viewBinding = true; buildConfig = true }
    defaultConfig {
        buildConfigField("String", "SENTINEL_CERT_SHA256", "\"${System.getenv("SENTINEL_CERT_SHA256")?.replace(":", "")?.trim()?.lowercase() ?: ""}\"")
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("androidx.work:work-runtime-ktx:2.9.1")
    // Ed25519 verification is required on minSdk 26 devices as well as newer Android releases.
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
