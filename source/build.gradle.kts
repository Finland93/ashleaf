plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose) apply false
}

// Reproducible build: no timestamps in archives, fixed file order.
subprojects {
    tasks.withType<AbstractArchiveTask>().configureEach {
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
    }
}

// SECURITY-REVIEW: forbidden-API check in every build.
// This is a coarse text search; Lint rules add finer checks.
// Add a ban here whenever the project rules forbid a new API.
val forbiddenApis: Map<String, String> = mapOf(
    "android.util.Log" to "rule 3: no logging",
    "println(" to "rule 3: no logging",
    "printStackTrace(" to "rule 3: no logging",
    "EditText" to "rule 5: system keyboard",
    "TextField(" to "rule 5: system keyboard",
    "InputConnection" to "rule 5: system keyboard",
    "ClipboardManager" to "rule 5: clipboard",
    "LocalClipboardManager" to "rule 5: clipboard",
    "SharedPreferences" to "rule 12: no SharedPreferences",
    "HttpURLConnection" to "rule 2: no HTTP",
    "okhttp3" to "rule 2: no HTTP libraries",
    "retrofit2" to "rule 2: no HTTP libraries",
    "com.google.firebase" to "rule 2: no Firebase",
    "com.google.android.gms" to "rule 2: no Play services",
    "clearFlags(WindowManager.LayoutParams.FLAG_SECURE" to "rule 4: FLAG_SECURE",
    // A27/C2: all network traffic only through Tor. Tor and IPtProxy are native code; the Kotlin
    // code has no TCP/UDP socket or URL call in any module.
    "java.net." to "rule 2: network only through Tor",
    "SocketChannel" to "rule 2: network only through Tor",
    "DatagramChannel" to "rule 2: network only through Tor",
    "WebView" to "rule 2: no web content",
    "SnowflakeProxy" to "A27/C4: no bridge for others (Snowflake proxy)",
)

// Unix sockets (Tor SOCKS and service sockets) only in the :transport-tor module.
val forbiddenOutsideTor: Map<String, String> = mapOf(
    "LocalSocket" to "A27/C2: Tor sockets only in :transport-tor",
    "LocalServerSocket" to "A27/C2: Tor sockets only in :transport-tor",
    "IPtProxy" to "A27/C4: bridges only in :transport-tor",
    "NativeTor" to "A27/C1: Tor only in :transport-tor",
)

tasks.register("scanForbiddenApis") {
    group = "verification"
    description = "Fails the build if the source code uses an API the project rules forbid."
    val root = rootDir
    val sources = fileTree(root) {
        include("**/src/**/*.kt", "**/src/**/*.java")
        exclude("**/build/**", "**/src/test/**", "**/src/androidTest/**")
    }
    inputs.files(sources)
    doLast {
        val violations = mutableListOf<String>()
        sources.files.sorted().forEach { file ->
            val inTor = file.relativeTo(root).invariantSeparatorsPath.startsWith("transport-tor/")
            val rules = if (inTor) forbiddenApis else forbiddenApis + forbiddenOutsideTor
            file.readLines().forEachIndexed { index, line ->
                rules.forEach { (pattern, reason) ->
                    if (line.contains(pattern)) {
                        violations += "${file.relativeTo(root)}:${index + 1}: '$pattern' ($reason)"
                    }
                }
            }
        }
        if (violations.isNotEmpty()) {
            throw GradleException("Kielletyt rajapinnat:\n" + violations.joinToString("\n"))
        }
    }
}

// SECURITY-REVIEW: rule 21. Emulator exceptions only in src/debug folders, and the release
// requires StrongBox. The marker "EMULATOR-EXCEPTION" belongs in every exception file.
tasks.register("verifyDebugOnlyExceptions") {
    group = "verification"
    description = "Checks that no emulator exception is in release or main sources."
    val root = rootDir
    val sources = fileTree(root) {
        include("**/src/**/*.kt", "**/src/**/*.java")
        exclude("**/build/**", "**/src/test/**", "**/src/androidTest/**")
    }
    val releasePolicy = file("core-storage/src/release/kotlin/app/ashleaf/storage/StrongBoxPolicy.kt")
    inputs.files(sources)
    inputs.file(releasePolicy)
    doLast {
        val bad = sources.files.filter { f ->
            f.readText().contains("EMULATOR-EXCEPTION") &&
                !f.invariantSeparatorsPath.contains("/src/debug/")
        }
        if (bad.isNotEmpty()) {
            throw GradleException("Emulator exception outside a debug folder:\n" + bad.joinToString("\n") { it.relativeTo(root).path })
        }
        if (!releasePolicy.readText().contains("const val REQUIRED = true")) {
            throw GradleException("Release does not require StrongBox")
        }
    }
}

subprojects {
    tasks.matching { it.name == "preBuild" }.configureEach {
        dependsOn(rootProject.tasks.named("scanForbiddenApis"))
        dependsOn(rootProject.tasks.named("verifyDebugOnlyExceptions"))
    }
}
