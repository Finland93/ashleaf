# Reproducible build check.
# Compares a published, signed APK with an unsigned APK you built yourself.
# The content of every zip entry must be bit-identical; only the v1 signature files
# (META-INF/*.SF, *.RSA, *.EC, *.DSA, MANIFEST.MF, stamp-cert-sha256) may be missing or differ.
# The v2/v3 signature block is not a zip entry, so it does not affect the comparison.
#
# Usage:
#   scripts\release\compare-apk.ps1 -Published ashleaf-0.0.1.apk -Built app\build\outputs\apk\release\app-release-unsigned.apk
#   add -CertSha256 <published fingerprint> to check the signature with apksigner (exactly one signer).
#
# SECURITY-REVIEW: the exception list is closed and exact; everything else (also new or missing entries) is an error.
param(
    [Parameter(Mandatory = $true)][string]$Published,
    [Parameter(Mandatory = $true)][string]$Built,
    [string]$CertSha256,
    [string]$BuildTools = 'C:\SDK\build-tools\37.0.0'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$signatureEntry = '^META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|EC|DSA)|stamp-cert-sha256)$'

function Get-EntryHashes([string]$path) {
    $map = @{}
    $zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $path))
    try {
        foreach ($e in $zip.Entries) {
            if ($e.FullName -cmatch $signatureEntry) { continue }
            if ($map.ContainsKey($e.FullName)) { throw "Two entries with the same name: $($e.FullName)" }
            $s = $e.Open()
            try {
                $sha = [System.Security.Cryptography.SHA256]::Create()
                $map[$e.FullName] = [System.BitConverter]::ToString($sha.ComputeHash($s)).Replace('-', '')
            } finally {
                $s.Dispose()
            }
        }
    } finally {
        $zip.Dispose()
    }
    return $map
}

$a = Get-EntryHashes $Published
$b = Get-EntryHashes $Built
$problems = @()
foreach ($k in $a.Keys) {
    if (-not $b.ContainsKey($k)) { $problems += "only in published: $k" }
    elseif ($a[$k] -ne $b[$k]) { $problems += "content differs: $k" }
}
foreach ($k in $b.Keys) { if (-not $a.ContainsKey($k)) { $problems += "only in built: $k" } }

if ($CertSha256) {
    $want = ($CertSha256 -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $out = & (Join-Path $BuildTools 'apksigner.bat') verify --min-sdk-version 34 --print-certs $Published 2>&1 | Out-String
    $ErrorActionPreference = $old
    if ($LASTEXITCODE -ne 0) { $problems += 'signature is not valid (apksigner verify)' }
    # Formats: "Signer #1 certificate SHA-256 digest:" and "V3.0 Signer: certificate SHA-256 digest:" (per scheme).
    # All schemes must show the same single certificate.
    $digests = @([regex]::Matches($out, 'Signer[^\r\n]*certificate SHA-256 digest: ([0-9a-f]+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    if (@($digests).Count -ne 1) { $problems += "signers: $(@($digests).Count), exactly 1 required: $((($out -split "`n") | Where-Object { $_.Trim() } | Select-Object -First 3) -join ' / ')" }
    elseif ($digests[0] -ne $want) { $problems += 'signing certificate fingerprint does not match' }
}

"Entries: published $($a.Count), built $($b.Count)"
if ($problems.Count -gt 0) {
    $problems | ForEach-Object { "ERROR: $_" }
    throw 'The APKs do not match'
}
'OK: content is bit-identical (apart from the signature)'
