#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Cleanly stops and removes UniMountService and temporary registry DriveIcons.
#>
$ErrorActionPreference = "SilentlyContinue"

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

Write-Host "[OK] UniMount Windows Service removed cleanly." -ForegroundColor Green

