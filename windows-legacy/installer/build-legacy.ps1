#Requires -Version 5.1
<#
.SYNOPSIS
    UniMount Classic / Legacy Edition Build Pipeline (Windows XP SP3 -> Windows 11, x86 32-bit & x64 64-bit)
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.0",
    [ValidateSet("x86", "x64")]
    [string]$Arch = "x86",
    [switch]$SkipMsi
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$LegacyDir = Join-Path $RepoRoot "windows-legacy"
$BuildDir = Join-Path $LegacyDir "build-$Arch"
$DistDir = Join-Path $RepoRoot "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " UniMount Classic/Legacy Build (v$Version - $Arch - XP SP3 -> Win 11)" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

$CmakeArch = if ($Arch -eq "x86") { "Win32" } else { "x64" }

cmake -S $LegacyDir -B $BuildDir -A $CmakeArch
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed!" }

cmake --build $BuildDir --config Release
if ($LASTEXITCODE -ne 0) { throw "CMake build failed!" }

$BinDir = Join-Path $BuildDir "Release"
& (Join-Path $BinDir "test_legacy_core.exe")
if ($LASTEXITCODE -ne 0) { throw "Legacy C++17 unit tests failed!" }

# Create Portable ZIP (ideal for Windows XP SP3 / WinPE / USB Forensic kits)
$ZipOut = Join-Path $DistDir "UniMount-$Version-Legacy-$Arch-Portable.zip"
Compress-Archive -Path @(
    (Join-Path $BinDir "UniMount.exe"),
    (Join-Path $BinDir "unimountd.exe"),
    (Join-Path $BinDir "unimount-cli.exe")
) -DestinationPath $ZipOut -Force
Write-Host "[OK] Portable ZIP ready: $ZipOut" -ForegroundColor Green

if (-not $SkipMsi) {
    $wixCmd = Get-Command wix -ErrorAction SilentlyContinue
    if (-not $wixCmd) { throw "WiX CLI not found. Install via: dotnet tool install --global wix" }
    wix extension add -g WixToolset.UI.wixext/5.0.0 2>$null | Out-Null

    $IconsDir = Join-Path $RepoRoot "windows\icons"
    $WixDir = Join-Path $RepoRoot "windows\installer\wix"
    $WxsFile = Join-Path $LegacyDir "installer\UniMountLegacy.wxs"
    $MsiOut = Join-Path $DistDir "UniMount-$Version-Legacy-$Arch.msi"
    $WixArgs = @(
        "build", $WxsFile,
        "-ext", "WixToolset.UI.wixext",
        "-arch", $Arch,
        "-d", "ProductVersion=$Version",
        "-d", "BinDir=$BinDir",
        "-d", "IconsDir=$IconsDir",
        "-d", "WixDir=$WixDir",
        "-o", $MsiOut
    )
    & wix @WixArgs
    if ($LASTEXITCODE -ne 0) { throw "WiX Legacy MSI build failed!" }
    Write-Host "[OK] XP-compatible MSI ready: $MsiOut" -ForegroundColor Green
}

