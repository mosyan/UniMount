#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Cleanly stops WHPX VMs, UniMountService, and removes DriveIcons & temporary runtime artifacts.
#>
$ErrorActionPreference = "SilentlyContinue"

Write-Host "Stopping active WHPX Micro-Linux VMs (flush & clean unmount)..." -ForegroundColor Yellow
$bridgeScript = "C:\Program Files\UniMount\scripts\whpx-linux-bridge.ps1"
if (Test-Path $bridgeScript) {
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $bridgeScript -Action unmount-all | Out-Null
}

Write-Host "Stopping UniMount UI & UniMountService..." -ForegroundColor Yellow
Stop-Process -Name "UniMount" -Force
Stop-Service -Name "UniMountService" -Force
Start-Sleep -Seconds 1

$svcBin = "C:\Program Files\UniMount\unimountd.exe"
if (Test-Path $svcBin) {
    & $svcBin --uninstall-service
} else {
    sc.exe delete UniMountService | Out-Null
}

# Clean up custom DriveIcons registry entries set by UniMount
$driveIconsBase = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons"
if (Test-Path $driveIconsBase) {
    Get-ChildItem $driveIconsBase | ForEach-Object {
        $defIcon = Join-Path $_.PSPath "DefaultIcon"
        if (Test-Path $defIcon) {
            $val = (Get-ItemProperty $defIcon).'(default)'
            if ($val -and $val -like '*UniMount*') {
                Remove-Item -Path $_.PSPath -Recurse -Force
            }
        }
    }
}

# Clean up runtime secret tokens & transient logs
$umData = Join-Path $env:ProgramData "UniMount"
Remove-Item -Force (Join-Path $umData "api.token")
Remove-Item -Recurse -Force (Join-Path $umData "whpx-vm\secrets")
Remove-Item -Recurse -Force (Join-Path $umData "whpx-vm\qmp")

Write-Host "[OK] UniMount Windows Service, WHPX Bridge & registry keys removed cleanly." -ForegroundColor Green
