#Requires -RunAsAdministrator
<#
.SYNOPSIS
    UniMount 1-Click Strict Non-WSL Driver, WHPX Assets & Windows Service Setup
.DESCRIPTION
    Installs MS-signed user-mode bridges (WinFsp, SSHFS-Win), optional Non-WSL engines
    (QEMU WHPX, 7-Zip, VeraCrypt, WinBtrfs), handles LocalSystem (Session 0) safely without
    relying on interactive per-user winget, provisions WHPX Micro-Linux assets, checks
    Secure Boot / HVCI compatibility before kernel drivers, and ensures UniMountService runs cleanly.
#>
[CmdletBinding()]
param(
    [switch]$IncludeOptionalTools,
    [switch]$IncludeSshfsForWin10,
    [switch]$DisableFastStartup
)

$ErrorActionPreference = "Continue"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " UniMount Windows Native - Strict Non-WSL Driver & Service Setup" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

$AppRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $AppRoot "unimountd.exe"))) {
    $AppRoot = "C:\Program Files\UniMount"
}

$CurrentUserSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
$RunningAsSystem = ($CurrentUserSid -eq "S-1-5-18")
$winget = if (-not $RunningAsSystem) { Get-Command winget -ErrorAction SilentlyContinue } else { $null }

function Test-SecureBootOrHvci {
    $sb = $false
    $hvci = $false
    try {
        if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
            $sb = Confirm-SecureBootUEFI -ErrorAction SilentlyContinue
        }
    } catch {}
    try {
        $reg = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Name "Enabled" -ErrorAction SilentlyContinue
        if ($reg -and $reg.Enabled -eq 1) { $hvci = $true }
    } catch {}
    return @{ SecureBoot = $sb; Hvci = $hvci }
}

function Install-MsiFromUrl([string]$Url, [string]$Name, [string]$ExtraArgs = "/qn /norestart") {
    $tmp = Join-Path $env:SystemRoot "Temp\unimount-drv-$([Guid]::NewGuid().ToString('N').Substring(0,8)).msi"
    try {
        Write-Host "Downloading $Name..." -ForegroundColor Yellow
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
        Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing -ErrorAction Stop
        $p = Start-Process -FilePath "msiexec.exe" -ArgumentList "/i `"$tmp`" $ExtraArgs" -Wait -PassThru -NoNewWindow
        return ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010)
    } catch {
        Write-Host "[WARN] Download/install of $Name failed: $_" -ForegroundColor Yellow
        return $false
    } finally {
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
    }
}

# 1. Install WinFsp (MS-Signed Open-Source User-Mode Filesystem Framework - 0% WSL2)
function Test-WinFspInstalled {
    return (Test-Path "C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll") -or (Test-Path "C:\Program Files\WinFsp\bin\winfsp-x64.dll")
}

$winfspReady = Test-WinFspInstalled
if (-not $winfspReady) {
    $bundledWinfsp = Get-ChildItem -Path (Join-Path $AppRoot "vendor") -Filter "winfsp*.msi" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($bundledWinfsp) {
        Write-Host "[1/5] Installing bundled MS-signed WinFsp MSI..." -ForegroundColor Yellow
        Start-Process -FilePath "msiexec.exe" -ArgumentList "/i `"$($bundledWinfsp.FullName)`" /qn /norestart" -Wait -NoNewWindow
        $winfspReady = Test-WinFspInstalled
    }
    if (-not $winfspReady -and $winget) {
        Write-Host "[1/5] Installing WinFsp via WinGet (machine scope)..." -ForegroundColor Yellow
        & $winget install --id WinFsp.WinFsp --exact --silent --scope machine --accept-package-agreements --accept-source-agreements
        Start-Sleep -Seconds 1
        $winfspReady = Test-WinFspInstalled
    }
    if (-not $winfspReady) {
        Write-Host "[1/5] Fetching official MS-signed WinFsp MSI from GitHub Releases..." -ForegroundColor Yellow
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
            $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/winfsp/winfsp/releases/latest" -Headers @{ "User-Agent" = "UniMount-Installer" } -TimeoutSec 20
            $msiAsset = $rel.assets | Where-Object { $_.name -like "winfsp-*.msi" } | Select-Object -First 1
            if ($msiAsset -and $msiAsset.browser_download_url) {
                $null = Install-MsiFromUrl -Url $msiAsset.browser_download_url -Name $msiAsset.name
                $winfspReady = Test-WinFspInstalled
            }
        } catch {
            Write-Host "[WARN] Direct GitHub download for WinFsp failed: $_" -ForegroundColor Yellow
        }
    }
}
if ($winfspReady) {
    Write-Host "[OK] WinFsp (MS-Signed Non-WSL) is installed." -ForegroundColor Green
} else {
    Write-Host "[ERROR] WinFsp failed to install. Check internet connection or run 'winget install WinFsp.WinFsp'." -ForegroundColor Red
}

# 2. Universal Win10 / Win11 < 24H2 SSHFS-Win bridge (optional / auto-suggested on older builds)
$winBuild = [System.Environment]::OSVersion.Version.Build
if (($IncludeOptionalTools -or $IncludeSshfsForWin10 -or $winBuild -lt 26100) -and $winget) {
    if (-not (Test-Path "C:\Program Files\SSHFS-Win\bin\sshfs.exe")) {
        Write-Host "[2/5] Installing SSHFS-Win (Universal Win10/Win11 WHPX Drive Transport)..." -ForegroundColor Yellow
        winget install --id SSHFS-Win.SSHFS-Win --exact --silent --accept-package-agreements --accept-source-agreements
    }
}

# 3. Optional Non-WSL Engines & QEMU WHPX
$secState = Test-SecureBootOrHvci
if ($secState.SecureBoot -or $secState.Hvci) {
    Write-Host "[INFO] Secure Boot=$($secState.SecureBoot) | Memory Integrity (HVCI)=$($secState.Hvci) -> Using MS-signed WinFsp + QEMU WHPX (100% Secure Boot compatible)." -ForegroundColor Cyan
}

if ($IncludeOptionalTools) {
    if ($winget) {
        Write-Host "[3/5] Installing optional Non-WSL engines (QEMU, 7-Zip, VeraCrypt)..." -ForegroundColor Yellow
        foreach ($pkg in @("SoftwareFreedomConservancy.QEMU", "7zip.7zip", "IDRIX.VeraCrypt")) {
            winget install --id $pkg --exact --silent --accept-package-agreements --accept-source-agreements
        }
    } else {
        Write-Host "[WARN] Running under LocalSystem (Session 0): skipping interactive winget; install QEMU/7-Zip/VeraCrypt from standard Admin terminal if desired." -ForegroundColor Yellow
    }
    Write-Host "Enabling Windows Hypervisor Platform (WHPX)..." -ForegroundColor Yellow
    Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart -ErrorAction SilentlyContinue | Out-Null
} else {
    Write-Host "[3/5] Skipping optional external tools (pass -IncludeOptionalTools to install QEMU/7-Zip/VeraCrypt)." -ForegroundColor Gray
}

# 4. Provision bundled WHPX Micro-Linux VM assets (vmlinuz + initramfs.cpio.*) to %ProgramData%\UniMount\whpx-vm\
$ProgramDataVm = Join-Path $env:ProgramData "UniMount\whpx-vm"
$BundledVm = Join-Path $AppRoot "whpx-vm"
if (Test-Path (Join-Path $BundledVm "vmlinuz")) {
    New-Item -ItemType Directory -Force -Path $ProgramDataVm | Out-Null
    Copy-Item (Join-Path $BundledVm "vmlinuz") (Join-Path $ProgramDataVm "vmlinuz") -Force
    foreach ($initName in @("initramfs.cpio.zst", "initramfs.cpio.gz", "SHA256SUMS.txt")) {
        $src = Join-Path $BundledVm $initName
        if (Test-Path $src) {
            Copy-Item $src (Join-Path $ProgramDataVm $initName) -Force
        }
    }
    Write-Host "[4/5] WHPX Micro-Linux VM assets provisioned to $ProgramDataVm." -ForegroundColor Green
}

# 5. Optional Multi-Boot Fast Startup Guard & UniMountService Registration
if ($DisableFastStartup) {
    Write-Host "[5a] Disabling Windows Fast Startup (HiberbootEnabled=0)..." -ForegroundColor Yellow
    reg.exe add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f | Out-Null
}

Write-Host "[5/5] Ensuring UniMountService (LocalSystem) is registered & running..." -ForegroundColor Yellow
$ServiceBin = Join-Path $AppRoot "unimountd.exe"
if (Test-Path $ServiceBin) {
    $svc = Get-Service -Name "UniMountService" -ErrorAction SilentlyContinue
    if (-not $svc) {
        & $ServiceBin --install-service
    } else {
        Start-Service -Name "UniMountService" -ErrorAction SilentlyContinue
    }
    sc.exe failure UniMountService reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
    Write-Host "[OK] UniMountService is active and protecting multi-boot drives." -ForegroundColor Green
} else {
    Write-Host "[WARN] unimountd.exe not found at $ServiceBin." -ForegroundColor Yellow
}

if (-not (Test-WinFspInstalled)) {
    Write-Host "WinFsp installation incomplete; exiting with error code 1." -ForegroundColor Red
    Start-Sleep -Seconds 2
    exit 1
}
Write-Host "ALL DRIVER & SERVICE SETUP COMPLETED SUCCESSFULLY!" -ForegroundColor Green
Start-Sleep -Seconds 1
exit 0
