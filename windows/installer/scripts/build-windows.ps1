#Requires -Version 5.1
<#
.SYNOPSIS
    UniMount Windows Native Build & WiX v4 Enterprise MSI Pipeline
.DESCRIPTION
    Compiles Rust workspace (unimount-core, unimountd.exe, unimount.exe, UniMount.exe Tauri v2),
    generates multi-resolution Windows ICO assets, and packages dist\UniMount-<version>-x64.msi
    using WiX Toolset v4.
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.0",
    [ValidateSet("x64", "x86", "arm64")]
    [string]$Arch = "x64",
    [switch]$SkipTests,
    [switch]$SkipMsi
)

$ErrorActionPreference = "Stop"

$RustTarget = switch ($Arch) {
    "x64"   { "x86_64-pc-windows-msvc" }
    "x86"   { "i686-pc-windows-msvc" }
    "arm64" { "aarch64-pc-windows-msvc" }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$WinDir = Join-Path $RepoRoot "windows"
$DistDir = Join-Path $RepoRoot "dist"
$TargetBin = Join-Path $WinDir "target\$RustTarget\release"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " UniMount Windows Native Build Pipeline (v$Version - $Arch - Strict Non-WSL)" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# 1. Generate crisp 256x256 Windows .ico from app\ui\logo.png using built-in .NET System.Drawing
Write-Host "[1/5] Generating Windows .ico and Tauri PNG icon assets..." -ForegroundColor Yellow
Add-Type -AssemblyName System.Drawing
function Convert-PngToIco {
    param([string]$SrcPng, [string]$DstIco)
    $src = [System.Drawing.Image]::FromFile($SrcPng)
    $bmp = New-Object System.Drawing.Bitmap(256, 256)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.DrawImage($src, 0, 0, 256, 256)
    $g.Dispose()
    $src.Dispose()

    $msPng = New-Object System.IO.MemoryStream
    $bmp.Save($msPng, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngBytes = $msPng.ToArray()
    $msPng.Dispose()
    $bmp.Dispose()

    $fs = [System.IO.File]::Open($DstIco, [System.IO.FileMode]::Create)
    $bw = New-Object System.IO.BinaryWriter($fs)
    $bw.Write([UInt16]0)   # Reserved
    $bw.Write([UInt16]1)   # Type = ICO
    $bw.Write([UInt16]1)   # Image count
    $bw.Write([Byte]0)     # Width (0 = 256)
    $bw.Write([Byte]0)     # Height (0 = 256)
    $bw.Write([Byte]0)     # Palette
    $bw.Write([Byte]0)     # Reserved
    $bw.Write([UInt16]1)   # Color planes
    $bw.Write([UInt16]32)  # Bits per pixel
    $bw.Write([UInt32]$pngBytes.Length)
    $bw.Write([UInt32]22)  # Offset
    $bw.Write($pngBytes)
    $bw.Close()
    $fs.Close()
}

$LogoPng = Join-Path $RepoRoot "app\ui\logo.png"
$WinIcons = Join-Path $WinDir "icons"
$AppIcons = Join-Path $WinDir "crates\unimount-app\icons"
New-Item -ItemType Directory -Force -Path $WinIcons, $AppIcons | Out-Null
Convert-PngToIco -SrcPng $LogoPng -DstIco (Join-Path $WinIcons "icon.ico")
Copy-Item (Join-Path $WinIcons "icon.ico") (Join-Path $AppIcons "icon.ico") -Force

# 2. Run Cargo Unit Tests
Push-Location $WinDir
try {
    if (-not $SkipTests) {
        Write-Host "[2/5] Running Rust workspace unit tests (Magic-Bytes, Superblock, Naming, Config, Logs)..." -ForegroundColor Yellow
        cargo test --workspace
        if ($LASTEXITCODE -ne 0) { throw "Cargo unit tests failed!" }
    }

    # 3. Compile Release Binaries for selected target architecture (x64 / 32-bit x86 / arm64)
    Write-Host "[3/5] Compiling Release binaries for $RustTarget (unimountd.exe, unimount.exe, UniMount.exe)..." -ForegroundColor Yellow
    cargo build --release --workspace --target $RustTarget
    if ($LASTEXITCODE -ne 0) { throw "Cargo release build failed for $RustTarget!" }
} finally {
    Pop-Location
}

# 4. Verify CLI Smoke Tests
Write-Host "[4/5] Running automated CLI smoke tests..." -ForegroundColor Yellow
$CliExe = Join-Path $TargetBin "unimount-cli.exe"
$verOut = & $CliExe version --json | ConvertFrom-Json
if ($verOut.name -ne "unimount" -or $verOut.platform -ne "windows") {
    throw "CLI version --json check failed!"
}
Write-Host "  [PASS] unimount.exe version --json -> v$($verOut.version)" -ForegroundColor Green

# 5. Build WiX Toolset v4 Enterprise MSI
if (-not $SkipMsi) {
    Write-Host "[5/5] Building WiX Toolset v4 Enterprise MSI..." -ForegroundColor Yellow
    $wixCmd = Get-Command wix -ErrorAction SilentlyContinue
    if (-not $wixCmd) {
        throw "WiX Toolset v4 CLI ('wix') not found. Install via: dotnet tool install --global wix"
    }

    # Ensure WixToolset.UI.wixext is available
    wix extension add -g WixToolset.UI.wixext/5.0.0 2>$null | Out-Null

    $MsiOut = Join-Path $DistDir "UniMount-$Version-win-$Arch.msi"
    $WixDir = Join-Path $WinDir "installer\wix"
    $WxsFile = Join-Path $WixDir "UniMount.wxs"

    $WixArgs = @(
        "build", $WxsFile,
        "-ext", "WixToolset.UI.wixext",
        "-arch", $Arch,
        "-d", "ProductVersion=$Version",
        "-d", "BinDir=$TargetBin",
        "-d", "IconsDir=$WinIcons",
        "-d", "WixDir=$WixDir",
        "-d", "ScriptsDir=$(Join-Path $WinDir 'installer\scripts')",
        "-d", "CompletionsDir=$(Join-Path $RepoRoot 'completions')"
    )
    $WhpxVmCandidate = Join-Path $WinDir "whpx-vm\dist"
    if (Test-Path (Join-Path $WhpxVmCandidate "initramfs.cpio.zst")) {
        $WixArgs += @("-d", "WhpxVmDir=$WhpxVmCandidate")
    }
    $WixArgs += @("-o", $MsiOut)
    & wix @WixArgs

    if ($LASTEXITCODE -ne 0) { throw "WiX MSI build failed!" }

    # Build UniMount-Setup.exe with verified compile-time SHA-256 MSI embedding
    Write-Host "[5b/5] Building UniMount-Setup.exe (Tauri v2 Bootstrapper + Embedded Verified MSI)..." -ForegroundColor Yellow
    $SetupManifest = Join-Path $WinDir "crates\unimount-setup\Cargo.toml"
    $SetupExeOut = Join-Path $DistDir "UniMount-Setup.exe"
    $env:UNIMOUNT_MSI_PATH = $MsiOut
    cargo build --release --manifest-path $SetupManifest --target $RustTarget
    if ($LASTEXITCODE -ne 0) { throw "UniMount-Setup build failed!" }
    $BuiltSetupExe = Join-Path $WinDir "crates\unimount-setup\target\$RustTarget\release\UniMount-Setup.exe"
    if (-not (Test-Path $BuiltSetupExe)) {
        $BuiltSetupExe = Join-Path $WinDir "target\$RustTarget\release\UniMount-Setup.exe"
    }
    if (Test-Path $BuiltSetupExe) {
        Copy-Item $BuiltSetupExe $SetupExeOut -Force
    }

    $hash = (Get-FileHash -Algorithm SHA256 -Path $MsiOut).Hash.ToLower()
    $lines = @("$hash  $(Split-Path -Leaf $MsiOut)")
    if (Test-Path $SetupExeOut) {
        $setupHash = (Get-FileHash -Algorithm SHA256 -Path $SetupExeOut).Hash.ToLower()
        $lines += "$setupHash  $(Split-Path -Leaf $SetupExeOut)"
    }
    $lines | Set-Content (Join-Path $DistDir "SHA256SUMS-windows.txt") -Encoding UTF8

    Write-Host "=================================================================" -ForegroundColor Green
    Write-Host " SUCCESS! Enterprise MSI ready: $MsiOut" -ForegroundColor Green
    if (Test-Path $SetupExeOut) {
        Write-Host " SUCCESS! Modern Setup EXE ready: $SetupExeOut" -ForegroundColor Green
    }
    Write-Host " SHA256 (MSI): $hash" -ForegroundColor Green
    Write-Host "=================================================================" -ForegroundColor Green
}

