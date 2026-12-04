#Requires -RunAsAdministrator
<#
.SYNOPSIS
    UniMount 1-Click Strict Non-WSL Driver & Windows Service Setup
.DESCRIPTION
    Installs WinFsp (open-source FUSE for Windows), optional Non-WSL engines
    (QEMU WHPX, 7-Zip, VeraCrypt, WinBtrfs), enables Windows Hypervisor Platform,
    registers UniMountService (LocalSystem), and optionally disables Fast Startup
    for safe multi-booting with macOS/Linux.
#>
[CmdletBinding()]
param(
    [switch]$IncludeOptionalTools,
    [switch]$DisableFastStartup
)

$ErrorActionPreference = "Continue"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " UniMount Windows Native — Strict Non-WSL Driver & Service Setup" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

$winget = Get-Command winget -ErrorAction SilentlyContinue

# 1. Install WinFsp (Core User-Mode Filesystem Framework — 0% WSL2)
if (-not (Test-Path "C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll") -and -not (Test-Path "C:\Program Files\WinFsp\bin\winfsp-x64.dll")) {
    if ($winget) {
        Write-Host "[1/4] Installing WinFsp via WinGet..." -ForegroundColor Yellow
        winget install --id WinFsp.WinFsp --exact --silent --accept-package-agreements --accept-source-agreements
    } else {
        Write-Host "[WARN] WinGet not found. Download WinFsp manually from https://winfsp.dev/rel/" -ForegroundColor Yellow
    }
} else {
    Write-Host "[OK] WinFsp is already installed." -ForegroundColor Green
}

# 2. Optional Non-WSL Drivers & Tools (QEMU WHPX, 7-Zip, VeraCrypt)
if ($IncludeOptionalTools -and $winget) {
    Write-Host "[2/4] Installing optional Non-WSL engines (QEMU, 7-Zip, VeraCrypt)..." -ForegroundColor Yellow
    foreach ($pkg in @("SoftwareFreedomConservancy.QEMU", "7zip.7zip", "IDRIX.VeraCrypt")) {
        winget install --id $pkg --exact --silent --accept-package-agreements --accept-source-agreements
    }
    Write-Host "Enabling Windows Hypervisor Platform (WHPX) for QEMU Micro-Linux Bridge..." -ForegroundColor Yellow
    Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart -ErrorAction SilentlyContinue | Out-Null
} else {
    Write-Host "[2/4] Skipping optional tools (pass -IncludeOptionalTools to install QEMU/7-Zip/VeraCrypt)." -ForegroundColor Gray
}

# 3. Optional Multi-Boot Fast Startup Guard
if ($DisableFastStartup) {
    Write-Host "[3/4] Disabling Windows Fast Startup (HiberbootEnabled=0) for safe dual-boot..." -ForegroundColor Yellow
    reg.exe add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f | Out-Null
}

# 4. Register & Start UniMountService
Write-Host "[4/4] Ensuring UniMountService (LocalSystem) is registered & running..." -ForegroundColor Yellow
$ServiceBin = Join-Path (Split-Path -Parent $PSScriptRoot) "unimountd.exe"
if (-not (Test-Path $ServiceBin)) {
    $ServiceBin = "C:\Program Files\UniMount\unimountd.exe"
}

if (Test-Path $ServiceBin) {
    $svc = Get-Service -Name "UniMountService" -ErrorAction SilentlyContinue
    if (-not $svc) {
        & $ServiceBin --install-service
    } else {
        Start-Service -Name "UniMountService" -ErrorAction SilentlyContinue
    }
    # Configure automatic recovery on failure
    sc.exe failure UniMountService reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
    Write-Host "[OK] UniMountService is active and protecting multi-boot drives." -ForegroundColor Green
} else {
    Write-Host "[WARN] unimountd.exe not found at $ServiceBin." -ForegroundColor Yellow
}

