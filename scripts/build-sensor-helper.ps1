# Rebuilds the embedded sensor helper and stages its third-party assets.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts/build-sensor-helper.ps1
# Optional offline inputs:
#   -ReleaseZip <path to LibreHardwareMonitor.zip v0.9.6>
#   -SourceZip  <path to LibreHardwareMonitor v0.9.6 source zip>
#
# The generated files live in src-tauri/resources/sensor-helper and are
# committed so `npm run tauri build` works offline. LHM is MPL-2.0; PawnIO
# modules are LGPL-2.1 (notices are copied next to the binaries).

param(
    [string]$ReleaseZip = "",
    [string]$SourceZip = "",
    [string]$WorkDir = (Join-Path $env:TEMP "blackbox-sensor-helper-build")
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$resources = Join-Path $repoRoot "src-tauri\resources\sensor-helper"
$helperSource = Join-Path $repoRoot "src-tauri\sensor-helper\Program.cs"
$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) { throw "csc.exe not found at $csc" }
if (-not (Test-Path $helperSource)) { throw "helper source not found at $helperSource" }

New-Item -ItemType Directory -Force -Path $WorkDir, $resources | Out-Null

$releaseUrl = "https://github.com/LibreHardwareMonitor/LibreHardwareMonitor/releases/download/v0.9.6/LibreHardwareMonitor.zip"
$sourceUrl = "https://github.com/LibreHardwareMonitor/LibreHardwareMonitor/archive/refs/tags/v0.9.6.zip"
$releaseSha = "086D9F1B5A99E643EDC2CFAAAC16051685B551E4C5AC0B32A57C58C0E529C001"

if (-not $ReleaseZip) {
    $ReleaseZip = Join-Path $WorkDir "LibreHardwareMonitor-0.9.6.zip"
    if (-not (Test-Path $ReleaseZip)) {
        Write-Host "Downloading LibreHardwareMonitor v0.9.6 release..."
        curl.exe -L --retry 3 --retry-delay 2 -sS -o $ReleaseZip $releaseUrl
        if ($LASTEXITCODE -ne 0) { throw "release download failed" }
    }
}
if (-not $SourceZip) {
    $SourceZip = Join-Path $WorkDir "LibreHardwareMonitor-0.9.6-src.zip"
    if (-not (Test-Path $SourceZip)) {
        Write-Host "Downloading LibreHardwareMonitor v0.9.6 source (PawnIO setup + licenses)..."
        curl.exe -L --retry 3 --retry-delay 2 -sS -o $SourceZip $sourceUrl
        if ($LASTEXITCODE -ne 0) { throw "source download failed" }
    }
}

$hash = (Get-FileHash -Path $ReleaseZip -Algorithm SHA256).Hash
if ($hash -ne $releaseSha) { throw "release zip SHA-256 mismatch: $hash" }

$releaseDir = Join-Path $WorkDir "release"
$sourceDir = Join-Path $WorkDir "source"
if (Test-Path $releaseDir) { Remove-Item $releaseDir -Recurse -Force }
if (Test-Path $sourceDir) { Remove-Item $sourceDir -Recurse -Force }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($ReleaseZip, $releaseDir)
[System.IO.Compression.ZipFile]::ExtractToDirectory($SourceZip, $sourceDir)
$sourceRoot = (Get-ChildItem $sourceDir -Directory | Select-Object -First 1).FullName

$dlls = @(
    "LibreHardwareMonitorLib.dll", "DiskInfoToolkit.dll", "HidSharp.dll",
    "RAMSPDToolkit-NDD.dll", "BlackSharp.Core.dll",
    "Microsoft.Bcl.AsyncInterfaces.dll", "Microsoft.Bcl.HashCode.dll",
    "System.Buffers.dll", "System.Memory.dll", "System.Numerics.Vectors.dll",
    "System.Resources.Extensions.dll", "System.Runtime.CompilerServices.Unsafe.dll",
    "System.Threading.Tasks.Extensions.dll", "System.Security.AccessControl.dll",
    "System.Security.Principal.Windows.dll", "System.Threading.AccessControl.dll",
    "System.Formats.Nrbf.dll", "System.Collections.Immutable.dll", "System.Reflection.Metadata.dll"
)
foreach ($dll in $dlls) {
    Copy-Item (Join-Path $releaseDir $dll) (Join-Path $resources $dll) -Force
}
Copy-Item (Join-Path $sourceRoot "LibreHardwareMonitor\Resources\PawnIO_setup.exe") (Join-Path $resources "PawnIO_setup.exe") -Force
Copy-Item (Join-Path $sourceRoot "LICENSE") (Join-Path $resources "LICENSE-LibreHardwareMonitor.txt") -Force
Copy-Item (Join-Path $sourceRoot "THIRD-PARTY-NOTICES.txt") (Join-Path $resources "THIRD-PARTY-NOTICES.txt") -Force
Copy-Item (Join-Path $sourceRoot "LibreHardwareMonitorLib\Resources\PawnIo\COPYING") (Join-Path $resources "PawnIO-COPYING.txt") -Force

& $csc /nologo /target:winexe /platform:x64 /optimize+ `
    "/out:$(Join-Path $resources 'blackbox-sensor-helper.exe')" `
    "/r:$(Join-Path $resources 'LibreHardwareMonitorLib.dll')" `
    $helperSource
if ($LASTEXITCODE -ne 0) { throw "csc failed with exit code $LASTEXITCODE" }
Write-Host "Sensor helper built in $resources"
