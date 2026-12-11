import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.gradle.process.ExecOperations
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "app.ashleaf.crypto"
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
    testImplementation(libs.junit)
    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    constraints {
        // The same already verified version as in the other modules (verification-metadata), no new artifact.
        androidTestImplementation("androidx.annotation:annotation:1.9.1")
    }
}

// Native binding (core-crypto/rust): library built for the development machine for JVM unit tests.
// The Android libraries are built separately with the NDK (cargoAndroid*).
val rustDir = layout.projectDirectory.dir("rust")
val cargo: String = listOf(
    System.getenv("CARGO_HOME")?.let { "$it/bin/cargo" },
    "${System.getProperty("user.home")}/.cargo/bin/cargo",
).firstOrNull { it != null && (file(it).exists() || file("$it.exe").exists()) } ?: "cargo"

val cargoHostBuild = tasks.register<Exec>("cargoHostBuild") {
    group = "build"
    description = "Builds ashleaf-sodium for the development machine (tests only)."
    workingDir = rustDir.asFile
    commandLine(cargo, "build", "--release", "--locked")
    inputs.dir(rustDir.dir("src"))
    inputs.dir(rustDir.dir("third_party"))
    inputs.files(rustDir.file("Cargo.toml"), rustDir.file("Cargo.lock"), rustDir.file("build.rs"))
    outputs.dir(rustDir.dir("target/release"))
}

// libsignal binding (core-crypto/signal). Always built --offline: the packages were
// downloaded and verified once; the build does not use the network.
// SECURITY-REVIEW: protoc is a pinned tool (checksum recorded).
val signalDir = layout.projectDirectory.dir("signal")
// Pinned protoc 36.2: PROTOC, else the ashleaf.protoc property (e.g. in ~/.gradle/gradle.properties), else PATH.
val protoc: String = System.getenv("PROTOC") ?: providers.gradleProperty("ashleaf.protoc").orNull ?: "protoc"

val cargoHostBuildSignal = tasks.register<Exec>("cargoHostBuildSignal") {
    group = "build"
    description = "Builds ashleaf-signal for the development machine (tests only)."
    workingDir = signalDir.asFile
    environment("PROTOC", protoc)
    commandLine(cargo, "build", "--release", "--locked", "--offline")
    inputs.dir(signalDir.dir("src"))
    inputs.files(signalDir.file("Cargo.toml"), signalDir.file("Cargo.lock"))
    outputs.dir(signalDir.dir("target/release"))
}

tasks.withType<Test>().configureEach {
    dependsOn(cargoHostBuild, cargoHostBuildSignal)
    systemProperty(
        "java.library.path",
        listOf(rustDir.dir("target/release"), signalDir.dir("target/release"))
            .joinToString(File.pathSeparator) { it.asFile.absolutePath },
    )
}

// Android libraries with the NDK. The NDK version is pinned.
// SECURITY-REVIEW: --remap-path-prefix and -ffile-prefix-map in build.rs keep development machine
// paths (user name) out of the .so files. Check: verifyNativeLibs.
val ndkVersionPinned = providers.gradleProperty("ashleaf.ndkVersion").get()
val androidMinApi = 34
android.ndkVersion = ndkVersionPinned

// Android ABI -> Rust target
val rustAbis = mapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "x86_64" to "x86_64-linux-android",
)

abstract class CargoNdkTask : DefaultTask() {
    @get:Inject abstract val exec: ExecOperations
    @get:Input abstract val cargo: Property<String>
    @get:Input abstract val ndkBin: Property<String>
    @get:Input abstract val abis: MapProperty<String, String>
    @get:Input abstract val minApi: Property<Int>
    @get:Internal abstract val rustDir: DirectoryProperty
    @get:Input abstract val libName: Property<String>
    @get:Input abstract val extraArgs: ListProperty<String>
    @get:Input abstract val extraEnv: MapProperty<String, String>
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) abstract val sources: ConfigurableFileCollection
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction
    fun build() {
        val windows = System.getProperty("os.name").lowercase().contains("windows")
        val ext = if (windows) ".cmd" else ""
        val bin = ndkBin.get()
        val root = rustDir.get().asFile
        val cargoHome = System.getenv("CARGO_HOME") ?: "${System.getProperty("user.home")}/.cargo"
        val rustflags = listOf(
            "--remap-path-prefix=${root.absolutePath}=/ashleaf",
            "--remap-path-prefix=${File(cargoHome).absolutePath}=/cargo",
        ).joinToString("\u001f")
        val out = outputDir.get().asFile
        out.deleteRecursively()
        abis.get().forEach { (abi, target) ->
            val t = target.replace('-', '_')
            val clang = "$bin/$target${minApi.get()}-clang$ext"
            exec.exec {
                workingDir = root
                commandLine(listOf(cargo.get(), "build", "--release", "--locked", "--target", target) + extraArgs.get())
                extraEnv.get().forEach { (k, v) -> environment(k, v) }
                environment("CC_$t", clang)
                environment("AR_$t", "$bin/llvm-ar" + if (windows) ".exe" else "")
                environment("CARGO_TARGET_${t.uppercase()}_LINKER", clang)
                environment("CARGO_ENCODED_RUSTFLAGS", rustflags)
            }
            val lib = "lib${libName.get()}.so"
            File(root, "target/$target/release/$lib").copyTo(File(out, "$abi/$lib"), overwrite = true)
        }
    }
}

val ndkHostTag = if (System.getProperty("os.name").lowercase().contains("windows")) "windows-x86_64" else "linux-x86_64"

val cargoPath = cargo
val rustRoot = rustDir
val cargoAndroidBuild = tasks.register<CargoNdkTask>("cargoAndroidBuild") {
    group = "build"
    description = "Builds ashleaf-sodium for Android (arm64-v8a, x86_64) with the pinned NDK."
    cargo.set(cargoPath)
    ndkBin.set(androidComponents.sdkComponents.sdkDirectory.map {
        it.dir("ndk/$ndkVersionPinned/toolchains/llvm/prebuilt/$ndkHostTag/bin").asFile.absolutePath
    })
    abis.set(rustAbis)
    minApi.set(androidMinApi)
    rustDir.set(rustRoot)
    libName.set("ashleaf_sodium")
    extraArgs.set(emptyList())
    extraEnv.set(emptyMap())
    sources.from(
        rustRoot.dir("src"),
        rustRoot.dir("third_party"),
        rustRoot.files("Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain.toml"),
    )
    outputDir.set(layout.buildDirectory.dir("rustJniLibs"))
}

val signalRoot = signalDir
val protocPath = protoc
val cargoAndroidBuildSignal = tasks.register<CargoNdkTask>("cargoAndroidBuildSignal") {
    group = "build"
    description = "Builds ashleaf-signal for Android (arm64-v8a, x86_64) with the pinned NDK, without network."
    cargo.set(cargoPath)
    ndkBin.set(androidComponents.sdkComponents.sdkDirectory.map {
        it.dir("ndk/$ndkVersionPinned/toolchains/llvm/prebuilt/$ndkHostTag/bin").asFile.absolutePath
    })
    abis.set(rustAbis)
    minApi.set(androidMinApi)
    rustDir.set(signalRoot)
    libName.set("ashleaf_signal")
    extraArgs.set(listOf("--offline"))
    extraEnv.set(mapOf("PROTOC" to protocPath))
    sources.from(signalRoot.dir("src"), signalRoot.files("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"))
    outputDir.set(layout.buildDirectory.dir("rustJniLibsSignal"))
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoAndroidBuild, CargoNdkTask::outputDir)
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoAndroidBuildSignal, CargoNdkTask::outputDir)
    }
}

// SECURITY-REVIEW: libsignal's log calls must have no implementation (rule 3).
// The lock file must contain no known logger and no network library.
val verifySignalLock = tasks.register("verifySignalLock") {
    group = "verification"
    description = "Checks that the ashleaf-signal dependencies contain no logger and no network code."
    val lock = signalRoot.file("Cargo.lock")
    inputs.file(lock)
    doLast {
        val names = Regex("""name = "([^"]+)"""").findAll(lock.asFile.readText()).map { it.groupValues[1] }.toSet()
        val banned = listOf(
            "android_logger", "env_logger", "simple_logger", "log4rs", "fern", "tracing-subscriber",
            "android-log-sys", "libsignal-net", "boring", "boring-sys", "reqwest", "hyper", "tokio-tungstenite",
        )
        val found = banned.filter { it in names }
        if (found.isNotEmpty()) throw GradleException("Forbidden package in the ashleaf-signal lock file: $found")
    }
}

// SECURITY-REVIEW: the .so must not contain development machine paths or the user name.
val verifyNativeLibs = tasks.register("verifyNativeLibs") {
    group = "verification"
    description = "Checks that the native libraries contain no development machine paths."
    val libDirs = listOf(cargoAndroidBuild.flatMap { it.outputDir }, cargoAndroidBuildSignal.flatMap { it.outputDir })
    val home = System.getProperty("user.home")
    val user = File(home).name
    libDirs.forEach { inputs.dir(it) }
    doLast {
        val files = libDirs.flatMap { it.get().asFileTree.files }
        val bad = files.filter { f ->
            val s = String(f.readBytes(), Charsets.ISO_8859_1)
            s.contains(home) || s.contains(home.replace('\\', '/')) || s.contains(user, ignoreCase = true)
        }
        if (bad.isNotEmpty()) throw GradleException("Development machine path in a native library:\n" + bad.joinToString("\n"))
        if (files.size != 2 * rustAbis.size) throw GradleException("Native libraries missing")
        // SECURITY-REVIEW (backdoor audit): the exported JNI functions are exactly the
        // functions in the source; an extra export fails the build.
        val expected = listOf(
            "accept", "decrypt", "encrypt", "envelopeKind", "fingerprint",
            "identityGenerate", "identityPublic", "initiate", "prekeysGenerate",
        ).map { "Java_app_ashleaf_crypto_signal_NativeSignal_$it" }.toSet()
        files.filter { it.name == "libashleaf_signal.so" }.forEach { f ->
            val found = Regex("Java_[A-Za-z0-9_]+").findAll(String(f.readBytes(), Charsets.ISO_8859_1)).map { it.value }.toSet()
            if (found != expected) throw GradleException("Unexpected JNI exports ${f.path}: ${found - expected} / missing ${expected - found}")
        }
    }
}
tasks.named("check") { dependsOn(verifyNativeLibs, verifySignalLock) }
