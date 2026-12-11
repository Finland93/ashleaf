import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "app.ashleaf.identity"
    ndkVersion = providers.gradleProperty("ashleaf.ndkVersion").get()
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        minSdk = 34
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = false
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(project(":core-crypto"))
    implementation(project(":core-parser"))
    // ML-DSA-87. Approved 2026-12-06.
    implementation(libs.bouncycastle.bcprov)
    testImplementation(libs.junit)
    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.test.ext.junit)
    constraints {
        // The same already verified version as in the other modules (verification-metadata), no new artifact.
        androidTestImplementation("androidx.annotation:annotation:1.9.1")
    }
}

// JVM tests use native libraries built for the development machine (libsodium, libsignal and parser bindings).
tasks.withType<Test>().configureEach {
    dependsOn(":core-crypto:cargoHostBuild", ":core-crypto:cargoHostBuildSignal", ":core-parser:cargoHostBuild")
    val root = rootProject.layout.projectDirectory
    systemProperty(
        "java.library.path",
        listOf("core-crypto/rust/target/release", "core-crypto/signal/target/release", "core-parser/rust/target/release")
            .joinToString(File.pathSeparator) { root.dir(it).asFile.absolutePath },
    )
}
