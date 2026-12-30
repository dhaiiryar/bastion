plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("com.google.devtools.ksp")
}

android {
    namespace = "app.bastion.mobile"
    compileSdk = 36
    // Pin NDK r29 (preinstalled on ubuntu-24.04 CI; defaults to 16 KB ELF page alignment).
    ndkVersion = "29.0.14206865"

    defaultConfig {
        applicationId = "app.bastion.mobile"
        minSdk = 26
        targetSdk = 36
        versionCode = 2
        versionName = "0.1.0-mvp"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    flavorDimensions += "distribution"

    productFlavors {
        create("standard") {
            dimension = "distribution"
            isDefault = true
            buildConfigField("boolean", "DEVICE_OWNER_SUPPORTED", "false")
        }
        create("deviceOwner") {
            dimension = "distribution"
            buildConfigField("boolean", "DEVICE_OWNER_SUPPORTED", "true")
        }
    }

    signingConfigs {
        val keystorePath = System.getenv("BASTION_KEYSTORE_PATH")
        if (!keystorePath.isNullOrBlank()) {
            val ksPassword = System.getenv("BASTION_KEYSTORE_PASSWORD")
            val alias = System.getenv("BASTION_KEY_ALIAS")
            val keyPass = System.getenv("BASTION_KEY_PASSWORD")
            require(!ksPassword.isNullOrBlank() && !alias.isNullOrBlank() && !keyPass.isNullOrBlank()) {
                "BASTION_KEYSTORE_PATH is set, so BASTION_KEYSTORE_PASSWORD, BASTION_KEY_ALIAS, and BASTION_KEY_PASSWORD must also be set."
            }
            create("release") {
                storeFile = file(keystorePath)
                storePassword = ksPassword
                keyAlias = alias
                keyPassword = keyPass
            }
        }
    }

    buildTypes {
        release {
            // Keep R8 shrinking disabled until JNA (com.sun.jna.**) and UniFFI (uniffi.**)
            // keep rules are verified in release instrumented tests; reflective JNI lookups
            // fail at runtime with UnsatisfiedLinkError or NoClassDefFoundError if stripped.
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release")
        }
    }

    dependenciesInfo {
        // Omit encrypted Play Store dependency metadata for reproducible and F-Droid builds.
        includeInApk = false
        includeInBundle = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            // Keep shared libraries uncompressed and 16 KB page-aligned for API 36.
            useLegacyPackaging = false
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("androidx.activity:activity-compose:1.11.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.10.0")
    implementation(platform("androidx.compose:compose-bom:2025.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.room:room-runtime:2.8.5")
    implementation("androidx.room:room-ktx:2.8.5")
    ksp("androidx.room:room-compiler:2.8.5")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation(platform("androidx.compose:compose-bom:2025.12.00"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
