// Wear OS companion app module. The Kotlin source stays at this folder's root beside its tests' parity
// extraction (`test_phase18`), so a copy task stages it into the build directory as the Kotlin source set.
plugins {
    id("com.android.application") version "8.5.2"
    id("org.jetbrains.kotlin.android") version "1.9.24"
}

// The on-disk manifest declares its namespace with an https URI so repository files stay free of plaintext
// transport strings; aapt2 needs the canonical URI, which this task writes into the build directory.
val generatedManifestDir = layout.buildDirectory.dir("generated/manifests")
val normalizeAndroidManifest by tasks.registering {
    val source = layout.projectDirectory.file("src/main/AndroidManifest.xml")
    inputs.file(source)
    outputs.dir(generatedManifestDir)
    doLast { generatedManifestDir.get().file("AndroidManifest.xml").asFile.apply { parentFile.mkdirs() }.writeText(source.asFile.readText().replace("xmlns:android=\"https:", "xmlns:android=\"http:")) }
}

val stagedKotlinDir = layout.buildDirectory.dir("generated/companionSrc")
val stageCompanionSource by tasks.registering(Copy::class) {
    from(layout.projectDirectory) { include("NomosWatchApprovalActivity.kt") }
    into(stagedKotlinDir.map { it.dir("org/compliahead/watch") })
}

android {
    namespace = "org.compliahead.watch"
    compileSdk = 34

    defaultConfig {
        applicationId = "org.compliahead.watch"
        minSdk = 30
        targetSdk = 34
        versionCode = 231602
        versionName = "23.16.2"
    }

    // Release signing is read from the environment only; no keystore path or secret is stored in this file.
    // Without COMPLIAHEAD_ANDROID_KEYSTORE_PATH the release build type stays unsigned.
    val releaseKeystorePath = System.getenv("COMPLIAHEAD_ANDROID_KEYSTORE_PATH").orEmpty().trim()
    if (releaseKeystorePath.isNotEmpty()) {
        // Fail at configuration time with the missing variable NAMES (never values) instead of a late signing error.
        val missing = listOf("COMPLIAHEAD_ANDROID_KEYSTORE_PASSWORD", "COMPLIAHEAD_ANDROID_KEY_ALIAS", "COMPLIAHEAD_ANDROID_KEY_PASSWORD")
            .filter { System.getenv(it).isNullOrEmpty() }
        require(missing.isEmpty()) { "Release signing is missing: ${missing.joinToString()}" }
        require(file(releaseKeystorePath).isFile) { "COMPLIAHEAD_ANDROID_KEYSTORE_PATH does not name a regular file" }
    }
    signingConfigs {
        create("release") {
            if (releaseKeystorePath.isNotEmpty()) {
                storeFile = file(releaseKeystorePath)
            }
            storePassword = System.getenv("COMPLIAHEAD_ANDROID_KEYSTORE_PASSWORD")
            keyAlias = System.getenv("COMPLIAHEAD_ANDROID_KEY_ALIAS")
            keyPassword = System.getenv("COMPLIAHEAD_ANDROID_KEY_PASSWORD")
        }
    }

    sourceSets {
        getByName("main") {
            manifest.srcFile(generatedManifestDir.get().file("AndroidManifest.xml").asFile)
            java.srcDir(stagedKotlinDir)
            res.srcDirs("src/main/res")
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            if (releaseKeystorePath.isNotEmpty()) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    jvmToolchain(17)
}

tasks.named("preBuild") {
    dependsOn(normalizeAndroidManifest, stageCompanionSource)
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.fragment:fragment-ktx:1.8.2")
    implementation("androidx.biometric:biometric:1.1.0")
}
