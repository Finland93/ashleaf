import java.util.zip.ZipEntry
import java.io.ByteArrayInputStream
import java.util.zip.ZipFile
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    // OPEN: the final application id is decided before the first release.
    // It cannot change after release without breaking updates.
    namespace = "app.ashleaf"
    ndkVersion = providers.gradleProperty("ashleaf.ndkVersion").get()
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        applicationId = "app.ashleaf"
        minSdk = 34
        targetSdk = 37
        versionCode = 1
        versionName = "0.0.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // GrapheneOS supports only 64-bit Pixels; x86_64 is for emulator testing.
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            // SECURITY-REVIEW: R8 removes logging (proguard-rules.pro), rule 3.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            // Reproducible build: no git information in the APK.
            vcsInfo.include = false
            // Signing happens on a separate offline machine, never here.
            signingConfig = null
        }
        debug {
            // Debug is a different app, so it never replaces a release install (rule 21).
            applicationIdSuffix = ".debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = false
    }

    // SECURITY-REVIEW: no dependency info block (encrypted by Google) in the APK.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
        checkDependencies = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

// SECURITY-REVIEW: guard for the merged release manifest. Fails the build if a
// dependency brings a permission or an exported component that is not approved here.
// A new permission is added to this list only by decision.
val allowedPermissions = setOf(
    // androidx.core: signature-level, for the app's own use only.
    "app.ashleaf.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
    // System PIN prompt (BiometricPrompt, DEVICE_CREDENTIAL only). Normal permission.
    "android.permission.USE_BIOMETRIC",
    // Dead man's switch and locking: normal permissions.
    "android.permission.HIDE_OVERLAY_WINDOWS",
    "android.permission.DETECT_SCREEN_RECORDING",
    "android.permission.DETECT_SCREEN_CAPTURE",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    // A27/C5: Tor in the :tor process. INTERNET only for Tor and IPtProxy (native code;
    // the build forbids Kotlin network calls). Foreground service specialUse; notification "Running".
    "android.permission.INTERNET",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
    "android.permission.POST_NOTIFICATIONS",
)
val allowedExported = setOf("app.ashleaf.MainActivity")

// SECURITY-REVIEW: T-15 (rule 8) and backdoor audit. Backup, device transfer,
// debuggable and cleartext network are closed; the build checks that no change opens them.
val backupDomains = listOf(
    "root", "file", "database", "sharedpref", "external",
    "device_root", "device_file", "device_database", "device_sharedpref",
)
val requiredAppAttributes = mapOf(
    "allowBackup" to "false",
    "fullBackupContent" to "false",
    "usesCleartextTraffic" to "false",
    "hasFragileUserData" to "false",
)
val forbiddenTrueAppAttributes = listOf("debuggable", "testOnly", "allowClearUserData", "requestLegacyExternalStorage")

fun parseXml(bytes: ByteArray): org.w3c.dom.Document {
    val factory = javax.xml.parsers.DocumentBuilderFactory.newInstance()
    factory.isNamespaceAware = true
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    return factory.newDocumentBuilder().parse(ByteArrayInputStream(bytes))
}

/** T-15: `<application>`-level settings. Returns the problems found. */
fun applicationProblems(doc: org.w3c.dom.Document): List<String> {
    val ns = "http://schemas.android.com/apk/res/android"
    val apps = doc.getElementsByTagName("application")
    if (apps.length != 1) return listOf("application elements: ${apps.length}")
    val app = apps.item(0) as org.w3c.dom.Element
    val problems = mutableListOf<String>()
    for ((attr, want) in requiredAppAttributes) {
        val v = app.getAttributeNS(ns, attr)
        if (v != want) problems += "application $attr=\"$v\" (required $want)"
    }
    for (attr in forbiddenTrueAppAttributes) {
        if (app.getAttributeNS(ns, attr) == "true") problems += "application $attr=true"
    }
    if (app.getAttributeNS(ns, "dataExtractionRules").isEmpty()) problems += "dataExtractionRules missing"
    if (app.getAttributeNS(ns, "networkSecurityConfig").isEmpty()) problems += "networkSecurityConfig missing"
    return problems
}

/** T-15: cloud backup and device transfer exclude every domain, and nothing is included. */
fun extractionProblems(doc: org.w3c.dom.Document): List<String> {
    val problems = mutableListOf<String>()
    if (doc.getElementsByTagName("include").length != 0) problems += "data_extraction_rules: include rule"
    for (section in listOf("cloud-backup", "device-transfer")) {
        val nodes = doc.getElementsByTagName(section)
        if (nodes.length != 1) {
            problems += "data_extraction_rules: $section sections: ${nodes.length}"
            continue
        }
        val excludes = (nodes.item(0) as org.w3c.dom.Element).getElementsByTagName("exclude")
        val closed = (0 until excludes.length).map { excludes.item(it) as org.w3c.dom.Element }
            .filter { it.getAttribute("path") == "." }.map { it.getAttribute("domain") }.toSet()
        for (d in backupDomains) if (d !in closed) problems += "data_extraction_rules: $section does not exclude domain $d"
    }
    return problems
}

/** Cleartext forbidden and no trusted certificate authorities (all traffic goes through Tor). */
fun networkConfigProblems(doc: org.w3c.dom.Document): List<String> {
    val problems = mutableListOf<String>()
    val base = doc.getElementsByTagName("base-config")
    if (base.length != 1 || (base.item(0) as org.w3c.dom.Element).getAttribute("cleartextTrafficPermitted") != "false") {
        problems += "network_security_config: base-config does not forbid cleartext"
    }
    if (doc.getElementsByTagName("certificates").length != 0) problems += "network_security_config: luotettuja varmentajia"
    if (doc.getElementsByTagName("domain-config").length != 0) problems += "network_security_config: domain-config"
    if (doc.getElementsByTagName("debug-overrides").length != 0) problems += "network_security_config: debug-overrides"
    return problems
}

// Self-tests: the checks are not empty; they reject known bad inputs.
fun selfTestManifestChecks() {
    val a = "xmlns:android=\"http://schemas.android.com/apk/res/android\""
    val badApp = parseXml("<manifest $a><application android:allowBackup=\"true\" android:debuggable=\"true\"/></manifest>".toByteArray())
    val badRules = parseXml(
        "<data-extraction-rules><cloud-backup><exclude domain=\"root\" path=\".\"/><include domain=\"file\" path=\".\"/></cloud-backup></data-extraction-rules>".toByteArray(),
    )
    val badNet = parseXml(
        "<network-security-config><base-config cleartextTrafficPermitted=\"true\"><trust-anchors><certificates src=\"user\"/></trust-anchors></base-config></network-security-config>".toByteArray(),
    )
    val found = applicationProblems(badApp).size >= 6 && extractionProblems(badRules).size >= 10 && networkConfigProblems(badNet).size >= 2
    if (!found) throw GradleException("T-15 check self-test failed")
}

val verifyReleaseManifest = tasks.register("verifyReleaseManifest") {
    group = "verification"
    description = "Checks the permissions and exported components of the merged release manifest."
    dependsOn("processReleaseMainManifest")
    val manifest = layout.buildDirectory.file(
        "intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml",
    )
    inputs.file(manifest)
    val extractionRules = file("src/main/res/xml/data_extraction_rules.xml")
    val networkConfig = file("src/main/res/xml/network_security_config.xml")
    inputs.files(extractionRules, networkConfig)
    doLast {
        val ns = "http://schemas.android.com/apk/res/android"
        val factory = javax.xml.parsers.DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware = true
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        val doc = factory.newDocumentBuilder().parse(manifest.get().asFile)
        val problems = mutableListOf<String>()
        val perms = doc.getElementsByTagName("uses-permission")
        for (i in 0 until perms.length) {
            val name = (perms.item(i) as org.w3c.dom.Element).getAttributeNS(ns, "name")
            if (name !in allowedPermissions) problems += "oikeus: $name"
        }
        for (tag in listOf("activity", "activity-alias", "service", "receiver", "provider")) {
            val nodes = doc.getElementsByTagName(tag)
            for (i in 0 until nodes.length) {
                val e = nodes.item(i) as org.w3c.dom.Element
                val name = e.getAttributeNS(ns, "name")
                val exported = e.getAttributeNS(ns, "exported") == "true"
                if (exported && name !in allowedExported) problems += "viety $tag: $name"
            }
        }
        // A27/C5: the only service with a foreground type is Tor in its own process (specialUse).
        val services = doc.getElementsByTagName("service")
        var torFound = false
        for (i in 0 until services.length) {
            val e = services.item(i) as org.w3c.dom.Element
            val name = e.getAttributeNS(ns, "name")
            val type = e.getAttributeNS(ns, "foregroundServiceType")
            if (name == "app.ashleaf.tor.TorHostService") {
                torFound = true
                if (e.getAttributeNS(ns, "process") != ":tor") problems += "TorHostService not in the :tor process"
                if (e.getAttributeNS(ns, "exported") != "false") problems += "TorHostService not exported=false"
                if (type != "specialUse") problems += "TorHostService-tyyppi: $type"
            } else if (type.isNotEmpty()) {
                problems += "foreground service: $name ($type)"
            }
        }
        if (!torFound) problems += "TorHostService missing"
        // T-15: application-level settings and backup and network rules (the source files that go into the build).
        selfTestManifestChecks()
        problems += applicationProblems(doc)
        problems += extractionProblems(parseXml(extractionRules.readBytes()))
        problems += networkConfigProblems(parseXml(networkConfig.readBytes()))
        if (problems.isNotEmpty()) {
            throw GradleException("Release manifest is not acceptable:\n" + problems.joinToString("\n"))
        }
    }
}

// SECURITY-REVIEW: A27/C1–C3. The release APK dex must not contain the tor-android TorService
// (system-wide STATUS broadcast, TCP ports) or the jtorctl control client.
// IPtProxy.SnowflakeProxy stays in the dex (the IPtProxy native library looks the class up by name
// at start); referring to it is forbidden in the source code (scanForbiddenApis).
// A33/D7: test network settings only in the debug build.
val forbiddenDexTypes = listOf(
    "Lorg/torproject/jni/TorService;", "Lnet/freehaven/tor/control/", "TestingTorNetwork", "DirAuthority", "testnet.conf", "EmulatorAttestation",
    // T-36: test code and test libraries never end up in the release APK.
    "Lorg/junit/", "Ljunit/", "Landroidx/test/", "Lorg/mockito/", "Lapp/ashleaf/net/FakeTor", "AndroidJUnitRunner",
)
val requiredDexTypes = listOf("Lapp/ashleaf/tor/TorHostService;")

val verifyReleaseDex = tasks.register("verifyReleaseDex") {
    group = "verification"
    description = "Checks that the release APK dex contains no forbidden Tor classes."
    dependsOn("packageRelease")
    val apkDir = layout.buildDirectory.dir("outputs/apk/release")
    inputs.dir(apkDir)
    doLast {
        val apks = apkDir.get().asFile.listFiles { f -> f.name.endsWith(".apk") }.orEmpty()
        if (apks.isEmpty()) throw GradleException("release APK missing")
        val problems = mutableListOf<String>()
        for (apk in apks) {
            val zf = ZipFile(apk)
            val dex = mutableListOf<String>()
            try {
                val entries = zf.entries()
                while (entries.hasMoreElements()) {
                    val entry: ZipEntry = entries.nextElement()
                    if (entry.name.matches(Regex("classes\\d*\\.dex"))) {
                        val bytes: ByteArray = zf.getInputStream(entry).use { s -> s.readBytes() }
                        dex += String(bytes, Charsets.ISO_8859_1)
                    }
                }
            } finally {
                zf.close()
            }
            if (dex.isEmpty()) problems += "${apk.name}: no dex"
            for (t in forbiddenDexTypes) if (dex.any { d -> d.contains(t) }) problems += "${apk.name}: $t"
            // The check is not empty: a known class is found with the same search.
            for (t in requiredDexTypes) if (dex.none { d -> d.contains(t) }) problems += "${apk.name}: missing $t"
        }
        if (problems.isNotEmpty()) throw GradleException("Release dex is not acceptable:\n" + problems.joinToString("\n"))
    }
}

tasks.matching { it.name == "assembleRelease" || it.name == "check" }.configureEach {
    dependsOn(verifyReleaseManifest)
    dependsOn(verifyReleaseDex)
}

dependencies {
    implementation(project(":core-storage"))
    implementation(project(":core-crypto"))
    implementation(project(":core-identity"))
    implementation(project(":core-parser"))
    implementation(project(":transport-tor"))

    implementation(platform(libs.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.compose.foundation)
    implementation(libs.compose.ui)

    testImplementation(libs.junit)
    // Message pipeline tests on the emulator (the same approved libraries as in the other modules).
    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.test.ext.junit)
    // Compose UI tests (approved 2026-12-10); the manifest goes only into the debug APK as the test host activity.
    androidTestImplementation(platform(libs.compose.bom))
    androidTestImplementation(libs.compose.ui.test.junit4)
    debugImplementation(libs.compose.ui.test.manifest)
}
