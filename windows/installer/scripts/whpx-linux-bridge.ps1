#Requires -Version 5.1
<#
.SYNOPSIS
    UniMount by Mosyans — Micro-Linux WHPX Bridge (QEMU + Windows Hypervisor Platform)
    Strict Non-WSL equivalent to macOS `scripts/hvf-linux-bridge.sh`.
    Handles Linux LUKS/LUKS2 (cryptsetup), XFS, F2FS, Haiku BFS, and fallback EXT4/UFS2.
#>
param(
    [ValidateSet("status", "mount", "unlock")]
    [string]$Action = "status",
    [string]$Device = "",
    [int]$Partition = 0,
    [string]$MountPoint = "",
    [ValidatePattern('^[a-zA-Z0-9_+-]*$')]
    [string]$Format = "",
    [ValidateSet("ro", "rw")]
    [string]$Mode = "rw"
)

$ErrorActionPreference = "Stop"

if ($Device -match '[,"\r\n]') {
    Write-Error "Device path contains disallowed characters for QEMU drive option."
    exit 1
}

$QemuBin = (Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue).Source
if (-not $QemuBin -and (Test-Path "C:\Program Files\qemu\qemu-system-x86_64.exe")) {
    $QemuBin = "C:\Program Files\qemu\qemu-system-x86_64.exe"
}

$WhpxReady = Test-Path "C:\Windows\System32\WinHvPlatform.dll"
$BridgeDir = Join-Path $env:ProgramData "UniMount\whpx-vm"

if ($Action -eq "status") {
    Write-Output "WHPX_HARDWARE=$(if ($WhpxReady) { 1 } else { 0 })"
    Write-Output "QEMU_BIN=$(if ($QemuBin) { $QemuBin } else { 'missing' })"
    Write-Output "VM_ASSETS=$(if (Test-Path (Join-Path $BridgeDir 'vmlinuz')) { 'ready' } else { 'missing' })"
    exit 0
}

if (-not $QemuBin) {
    Write-Error "Micro-Linux WHPX Bridge membutuhkan qemu-system-x86_64.exe (winget install SoftwareFreedomConservancy.QEMU)."
    exit 1
}

$Kernel = Join-Path $BridgeDir "vmlinuz"
$Initrd = Join-Path $BridgeDir "initramfs.cpio.gz"

if (-not (Test-Path $Kernel) -or -not (Test-Path $Initrd)) {
    Write-Error "Kernel/initramfs Micro-Linux WHPX belum tersedia di $BridgeDir. Letakkan vmlinuz & initramfs.cpio.gz di folder tersebut."
    exit 1
}

$Accel = if ($WhpxReady) { "whpx,kernel-irqchip=off" } else { "tcg" }

& $QemuBin `
    -machine "q35,accel=$Accel" `
    -m 512M `
    -nographic `
    -kernel $Kernel `
    -initrd $Initrd `
    -append "console=ttyS0 quiet unimount_action=$Action unimount_fs=$Format unimount_mode=$Mode unimount_part=$Partition" `
    -drive "file=$Device,format=raw,if=virtio,read-only=$(if ($Mode -eq 'ro') { 'on' } else { 'off' })"

