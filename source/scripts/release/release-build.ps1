# Release build. Does not sign: signing is done by a human on an offline
# machine. Keys, passwords and keystore files never go into the repository (rule 18).
#
# 1. Requires a clean working tree (release only from a commit), unless -AllowDirty.
# 2. Builds the release APK twice from a clean state and requires bit-identical results.
#    Every build also runs the release checks (manifest, dex, forbidden APIs).
# 3. Copies the unsigned APK to dist\ and writes a SHA256SUMS file.
#
# Run from the project root:  scripts\release\release-build.ps1 [-AllowDirty]
param([switch]$AllowDirty, [string]$OutDir = 'dist')

$ErrorActionPreference = 'Stop'
$apk = 'app\build\outputs\apk\release\app-release-unsigned.apk'

$dirty = git status --porcelain
if ($dirty -and -not $AllowDirty) { throw 'Working tree has changes: release only from a commit (or -AllowDirty for a test build)' }
$commit = git rev-parse --verify --quiet HEAD
if (-not $commit) { $commit = 'no-commit' }

$hashes = @()
foreach ($i in 1, 2) {
    # PowerShell 5.1: tool progress on stderr (cargo) must not abort the script; success is the exit code.
    $ErrorActionPreference = 'Continue'
    & .\gradlew.bat --no-daemon -q clean assembleRelease
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "Build $i failed" }
    $hashes += (Get-FileHash $apk -Algorithm SHA256).Hash
}
if ($hashes[0] -ne $hashes[1]) { throw "APKs differ: the build is not reproducible ($($hashes[0]) / $($hashes[1]))" }

$version = (Select-String -Path 'app\build.gradle.kts' -Pattern 'versionName = "([^"]+)"').Matches[0].Groups[1].Value
New-Item -ItemType Directory -Force $OutDir | Out-Null
$name = "ashleaf-$version-unsigned.apk"
Copy-Item $apk (Join-Path $OutDir $name) -Force
$sum = "$($hashes[0].ToLowerInvariant())  $name"
Set-Content -Path (Join-Path $OutDir 'SHA256SUMS') -Value $sum -Encoding ascii

"Version: $version"
"Commit:  $commit$(if ($dirty) { ' (working tree has changes: NOT releasable)' })"
"SHA-256: $($hashes[0].ToLowerInvariant())"
"File:    $(Join-Path $OutDir $name)"
'Next: sign the APK on an offline computer (apksigner), then publish the certificate fingerprint.'
