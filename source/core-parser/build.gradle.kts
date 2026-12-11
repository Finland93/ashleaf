import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.gradle.process.ExecOperations
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "app.ashleaf.parser"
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
    // Pre-check for the libsignal wrapper (A22/P1): the same approved libashleaf_signal, no new dependency.
    implementation(project(":core-crypto"))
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

// Parser (core-parser/rust): library built for the development machine for JVM unit tests.
// On Android the parser runs in the isolatedProcess service (ParserService).
//
val parserRustDir = layout.projectDirectory.dir("rust")
val parserCargo: String = listOf(
    System.getenv("CARGO_HOME")?.let { "$it/bin/cargo" },
    "${System.getProperty("user.home")}/.cargo/bin/cargo",
).firstOrNull { it != null && (file(it).exists() || file("$it.exe").exists()) } ?: "cargo"

val parserHostBuild = tasks.register<Exec>("cargoHostBuild") {
    group = "build"
    description = "Builds ashleaf-parser for the development machine (tests only)."
    workingDir = parserRustDir.asFile
    commandLine(parserCargo, "build", "--release", "--locked")
    inputs.dir(parserRustDir.dir("src"))
    inputs.files(parserRustDir.file("Cargo.toml"), parserRustDir.file("Cargo.lock"))
    outputs.dir(parserRustDir.dir("target/release"))
}

tasks.withType<Test>().configureEach {
    dependsOn(parserHostBuild, ":core-crypto:cargoHostBuildSignal")
    val root = rootProject.layout.projectDirectory
    systemProperty(
        "java.library.path",
        listOf(parserRustDir.asFile.resolve("target/release"), root.dir("core-crypto/signal/target/release").asFile)
            .joinToString(File.pathSeparator) { it.absolutePath },
    )
}

// Android libraries with the NDK, like core-crypto (pinned NDK, path removal, check).
// SECURITY-REVIEW: --remap-path-prefix keeps development machine paths (user name) out of the .so.
val parserNdkVersion = providers.gradleProperty("ashleaf.ndkVersion").get()
val parserAbis = mapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "x86_64" to "x86_64-linux-android",
)

abstract class ParserNdkTask : DefaultTask() {
    @get:Inject abstract val exec: ExecOperations
    @get:Input abstract val cargo: Property<String>
    @get:Input abstract val ndkBin: Property<String>
    @get:Input abstract val abis: MapProperty<String, String>
    @get:Input abstract val minApi: Property<Int>
    @get:Internal abstract val rustDir: DirectoryProperty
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
                commandLine(cargo.get(), "build", "--release", "--locked", "--target", target)
                environment("CARGO_TARGET_${t.uppercase()}_LINKER", clang)
                environment("CARGO_ENCODED_RUSTFLAGS", rustflags)
            }
            File(root, "target/$target/release/libashleaf_parser.so")
                .copyTo(File(out, "$abi/libashleaf_parser.so"), overwrite = true)
        }
    }
}

val parserNdkHostTag = if (System.getProperty("os.name").lowercase().contains("windows")) "windows-x86_64" else "linux-x86_64"
val parserCargoPath = parserCargo
val parserRoot = parserRustDir
val parserAndroidBuild = tasks.register<ParserNdkTask>("cargoAndroidBuild") {
    group = "build"
    description = "Builds ashleaf-parser for Android (arm64-v8a, x86_64) with the pinned NDK."
    cargo.set(parserCargoPath)
    ndkBin.set(androidComponents.sdkComponents.sdkDirectory.map {
        it.dir("ndk/$parserNdkVersion/toolchains/llvm/prebuilt/$parserNdkHostTag/bin").asFile.absolutePath
    })
    abis.set(parserAbis)
    minApi.set(34)
    rustDir.set(parserRoot)
    sources.from(parserRoot.dir("src"), parserRoot.files("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"))
    outputDir.set(layout.buildDirectory.dir("rustJniLibs"))
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(parserAndroidBuild, ParserNdkTask::outputDir)
    }
}

// SECURITY-REVIEW: the .so must not contain development machine paths or the user name.
val verifyParserLibs = tasks.register("verifyNativeLibs") {
    group = "verification"
    description = "Checks that the parser libraries contain no development machine paths."
    val libs = parserAndroidBuild.flatMap { it.outputDir }
    val home = System.getProperty("user.home")
    val user = File(home).name
    inputs.dir(libs)
    doLast {
        val bad = libs.get().asFileTree.files.filter { f ->
            val s = String(f.readBytes(), Charsets.ISO_8859_1)
            s.contains(home) || s.contains(home.replace('\\', '/')) || s.contains(user, ignoreCase = true)
        }
        if (bad.isNotEmpty()) throw GradleException("Development machine path in a native library:\n" + bad.joinToString("\n"))
        if (libs.get().asFileTree.files.size != parserAbis.size) throw GradleException("Native libraries missing")
        // SECURITY-REVIEW (backdoor audit): the exported JNI functions are exactly these.
        val expected = listOf("assembleSigned", "parseAttestation", "parseFrame", "parsePairing", "parseRecord").map { "Java_app_ashleaf_parser_NativeParser_$it" }.toSet()
        libs.get().asFileTree.files.forEach { f ->
            val found = Regex("Java_[A-Za-z0-9_]+").findAll(String(f.readBytes(), Charsets.ISO_8859_1)).map { it.value }.toSet()
            if (found != expected) throw GradleException("Unexpected JNI exports ${f.path}: ${found - expected} / missing ${expected - found}")
        }
    }
}
tasks.named("check") { dependsOn(verifyParserLibs) }
