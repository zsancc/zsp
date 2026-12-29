import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

fun readAppVersion(): String {
    val vf = rootProject.file("../VERSION")
    if (vf.isFile) {
        val v = vf.readText(Charsets.UTF_8).trim().trimStart('v', 'V')
        if (v.isNotEmpty()) return v
    }
    return "2.1.4"
}

fun semverToCode(ver: String): Int {
    val parts = ver.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }
    val maj = parts.getOrElse(0) { 2 }
    val min = parts.getOrElse(1) { 0 }
    val pat = parts.getOrElse(2) { 0 }
    return maj * 10000 + min * 100 + pat
}

val appVer = readAppVersion()
val appVerCode = semverToCode(appVer)
val defaultServerUrl = (
    providers.gradleProperty("zspDefaultServer").orNull
        ?: System.getenv("ZSP_DEFAULT_SERVER")
        ?: ""
).trim().replace("\\", "\\\\").replace("\"", "\\\"")

val releaseKeystorePath = (
    providers.gradleProperty("zspKeystore").orNull
        ?: System.getenv("ZSP_KEYSTORE")
        ?: ""
).trim()
val releaseKeystorePass = (
    providers.gradleProperty("zspKeystorePass").orNull
        ?: System.getenv("ZSP_KEYSTORE_PASS")
        ?: ""
).trim()
val releaseKeyAlias = (
    providers.gradleProperty("zspKeyAlias").orNull
        ?: System.getenv("ZSP_KEY_ALIAS")
        ?: "zsp"
).trim()
val hasReleaseKeystore = releaseKeystorePath.isNotEmpty() &&
    releaseKeystorePass.isNotEmpty() &&
    File(releaseKeystorePath).isFile

android {
    namespace = "io.github.zsancc.zsp"
    compileSdk = 36
    buildToolsVersion = "34.0.0"

    defaultConfig {
        applicationId = "io.github.zsancc.zsp"
        minSdk = 26
        targetSdk = 35
        versionCode = appVerCode
        versionName = appVer
        buildConfigField("String", "DEFAULT_SERVER_URL", "\"$defaultServerUrl\"")

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    signingConfigs {
        create("release") {
            if (hasReleaseKeystore) {
                storeFile = File(releaseKeystorePath)
                storePassword = releaseKeystorePass
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeystorePass
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            signingConfig = if (hasReleaseKeystore) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
        debug {
            isMinifyEnabled = false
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
        compose = true
        buildConfig = true
    }
    packaging {
        jniLibs {
            // 关键：启用传统解包模式，使 Android 10-16 将 libzspcore.so 解压到具执行权限的 nativeLibraryDir
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.animation:animation")

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
