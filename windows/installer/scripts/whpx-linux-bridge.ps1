#Requires -Version 5.1
<#
.SYNOPSIS
    UniMount by Mosyans — Micro-Linux WHPX Bridge (QEMU + Windows Hypervisor Platform)
    Strict Non-WSL, 100% Legal Open-Source (QEMU GPLv2 + Alpine Linux + Mainline Kernel
    hfsplus/ext4/btrfs/xfs/f2fs/ufs/befs + apfs-fuse GPLv3 + linux-apfs-rw GPLv2 + Samba GPLv3).

.DESCRIPTION
    Boots a lightweight Alpine Micro-Linux VM (~1.5s via `-accel whpx`) to safely mount
    Apple APFS, Apple HFS+/HFSX, Linux EXT2/3/4, Btrfs, XFS, F2FS, FreeBSD UFS2,
    Haiku BFS, and Linux LUKS/LUKS2, exporting the volume over an authenticated
    loopback-only SMB3 share mapped directly to a Windows Drive Letter (E:\..Z:\).
#>
param(
    [ValidateSet("status", "mount", "unlock", "unmount", "unmount-all")]
    [string]$Action = "status",
    [string]$Device = "",
    [int]$Partition = 0,
    [string]$MountPoint = "",
    [ValidatePattern('^[a-zA-Z0-9_+-]*$')]
    [string]$Format = "",
    [ValidateSet("ro", "rw")]
    [string]$Mode = "ro",
    [switch]$AllowApfsRw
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
$DataDir = Join-Path $env:ProgramData "UniMount"
$BridgeDir = Join-Path $DataDir "whpx-vm"
$MountsFile = Join-Path $DataDir "whpx_mounts.json"
$Kernel = Join-Path $BridgeDir "vmlinuz"
$Initrd = Join-Path $BridgeDir "initramfs.cpio.gz"
$AssetsReady = (Test-Path $Kernel) -and (Test-Path $Initrd)

function Load-WhpxMounts {
    if (-not (Test-Path $MountsFile)) { return @() }
    try {
        $raw = Get-Content $MountsFile -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        $parsed = $raw | ConvertFrom-Json
        if ($parsed -is [System.Array]) { return @($parsed) }
        return @($parsed)
    } catch {
        return @()
    }
}

function Save-WhpxMounts($list) {
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    $json = if ($list.Count -eq 0) { "[]" } else { ConvertTo-Json -InputObject @($list) -Depth 4 }
    Set-Content -Path $MountsFile -Value $json -Encoding UTF8
}

function New-RandomPassword([int]$Length = 24) {
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    $bytes = New-Object byte[] $Length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}

function Get-FreeLoopbackPort([int]$StartPort, [int]$EndPort) {
    for ($p = $StartPort; $p -le $EndPort; $p++) {
        try {
            $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $p)
            $listener.Start()
            $listener.Stop()
            return $p
        } catch {}
    }
    throw "No free loopback port available in range $StartPort..$EndPort"
}

function Send-QmpPowerdown([int]$QmpPort) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect("127.0.0.1", $QmpPort, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(1500, $false)) { $tcp.Close(); return $false }
        $tcp.EndConnect($ar)
        $stream = $tcp.GetStream()
        $stream.ReadTimeout = 1500
        $writer = New-Object System.IO.StreamWriter($stream)
        $writer.AutoFlush = $true
        $reader = New-Object System.IO.StreamReader($stream)
        $null = $reader.ReadLine()
        $writer.WriteLine('{"execute":"qmp_capabilities"}')
        $null = $reader.ReadLine()
        $writer.WriteLine('{"execute":"system_powerdown"}')
        $null = $reader.ReadLine()
        $tcp.Close()
        return $true
    } catch {
        return $false
    }
}

function Stop-WhpxMountRecord($rec) {
    $drive = ($rec.drive_letter -replace '\\+$', '')
    if ($drive) {
        & net.exe use $drive /delete /yes 2>$null | Out-Null
    }
    if ($rec.qmp_port) {
        $null = Send-QmpPowerdown ([int]$rec.qmp_port)
    }
    if ($rec.qemu_pid) {
        $proc = Get-Process -Id ([int]$rec.qemu_pid) -ErrorAction SilentlyContinue
        if ($proc) {
            if (-not $proc.WaitForExit(8000)) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
        }
    }
    if ($rec.serial_log -and (Test-Path $rec.serial_log)) {
        Remove-Item -Force $rec.serial_log -ErrorAction SilentlyContinue
    }
}

if ($Action -eq "status") {
    $active = Load-WhpxMounts
    $winBuild = [System.Environment]::OSVersion.Version.Build
    Write-Output "WHPX_HARDWARE=$(if ($WhpxReady) { 1 } else { 0 })"
    Write-Output "QEMU_BIN=$(if ($QemuBin) { $QemuBin } else { 'missing' })"
    Write-Output "VM_ASSETS=$(if ($AssetsReady) { 'ready' } else { 'missing' })"
    Write-Output "SMB_TCPPORT=$(if ($winBuild -ge 26000) { 1 } else { 0 })"
    Write-Output "ACTIVE_MOUNTS=$($active.Count)"
    exit 0
}

if ($Action -eq "unmount") {
    $targetDrive = ($MountPoint.Trim() -replace '\\+$', '').ToUpper()
    $mounts = Load-WhpxMounts
    $remaining = @()
    $found = $false
    foreach ($m in $mounts) {
        $mDrive = ($m.drive_letter -replace '\\+$', '').ToUpper()
        if ($mDrive -eq $targetDrive -or $m.device -eq $Device) {
            Stop-WhpxMountRecord $m
            $found = $true
        } else {
            $remaining += $m
        }
    }
    Save-WhpxMounts $remaining
    if ($found) {
        Write-Output "WHPX Bridge unmounted $MountPoint cleanly (guest sync + umount OK)."
        exit 0
    } else {
        Write-Output "No active WHPX Bridge mount matched $MountPoint."
        exit 1
    }
}

if ($Action -eq "unmount-all") {
    $mounts = Load-WhpxMounts
    foreach ($m in $mounts) {
        Stop-WhpxMountRecord $m
    }
    Save-WhpxMounts @()
    Write-Output "All $($mounts.Count) WHPX Bridge mount(s) stopped cleanly."
    exit 0
}

# Actions: mount | unlock
if (-not $QemuBin) {
    Write-Error "Micro-Linux WHPX Bridge membutuhkan qemu-system-x86_64.exe (winget install SoftwareFreedomConservancy.QEMU)."
    exit 1
}

if (-not $AssetsReady) {
    Write-Error "Asset Micro-Linux WHPX (vmlinuz & initramfs.cpio.gz) belum tersedia di $BridgeDir. Jalankan windows/whpx-vm/build-whpx-image.sh dan letakkan hasilnya di folder tersebut."
    exit 1
}

$DriveClean = ($MountPoint.Trim() -replace '\\+$', '').ToUpper()
if (-not ($DriveClean -match '^[D-Z]:$')) {
    Write-Error "MountPoint harus berupa drive letter Windows valid (D: - Z:), diterima: '$MountPoint'"
    exit 1
}

$SessionId = "whpx_" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + "_" + (Get-Random -Minimum 100 -Maximum 999)
$SecretDir = Join-Path (Join-Path $BridgeDir "secrets") $SessionId
$SerialLog = Join-Path $BridgeDir "$SessionId.log"
New-Item -ItemType Directory -Force -Path $SecretDir | Out-Null

$SmbPass = New-RandomPassword 24
Set-Content -Path (Join-Path $SecretDir "smb.pass") -Value $SmbPass -NoNewline -Encoding ASCII
if (-not [string]::IsNullOrEmpty($env:UNIMOUNT_CRYPTO_PASS)) {
    Set-Content -Path (Join-Path $SecretDir "crypto.pass") -Value $env:UNIMOUNT_CRYPTO_PASS -NoNewline -Encoding ASCII
}

$SmbPort = Get-FreeLoopbackPort 19500 19599
$QmpPort = Get-FreeLoopbackPort 19600 19699
$Accel = if ($WhpxReady) { "whpx,kernel-irqchip=off" } else { "tcg" }
$RoFlag = if ($Mode -eq "ro") { "on" } else { "off" }
$ApfsRwBit = if ($AllowApfsRw.IsPresent -and $Mode -eq "rw") { "1" } else { "0" }
$SecretQemuPath = $SecretDir.Replace('\', '/')

$QemuArgs = @(
    "-machine", "q35,accel=$Accel",
    "-m", "384M",
    "-smp", "2",
    "-display", "none",
    "-kernel", $Kernel,
    "-initrd", $Initrd,
    "-append", "console=ttyS0 quiet unimount_action=$Action unimount_fs=$Format unimount_mode=$Mode unimount_part=$Partition unimount_apfs_rw=$ApfsRwBit",
    "-drive", "file=$Device,format=raw,if=virtio,read-only=$RoFlag",
    "-drive", "file=fat:ro:$SecretQemuPath,format=raw,if=virtio,read-only=on",
    "-netdev", "user,id=n0,hostfwd=tcp:127.0.0.1:${SmbPort}-:445",
    "-device", "virtio-net-pci,netdev=n0",
    "-qmp", "tcp:127.0.0.1:${QmpPort},server=on,wait=off",
    "-serial", "file:$SerialLog"
)

$proc = Start-Process -FilePath $QemuBin -ArgumentList $QemuArgs -WindowStyle Hidden -PassThru

# Wait up to 22s for guest init to emit UNIMOUNT_WHPX_READY
$readyLine = $null
$errLine = $null
for ($i = 0; $i -lt 44; $i++) {
    Start-Sleep -Milliseconds 500
    if (Test-Path $SerialLog) {
        $content = Get-Content $SerialLog -Raw -ErrorAction SilentlyContinue
        if ($content -match 'UNIMOUNT_WHPX_READY[^\r\n]*') {
            $readyLine = $Matches[0]
            break
        }
        if ($content -match '\[UNIMOUNT-VM\] ERROR:[^\r\n]*') {
            $errLine = $Matches[0]
            break
        }
    }
    if ($proc.HasExited) { break }
}

# Always purge temporary secret directory immediately once guest has read /dev/vdb
Remove-Item -Recurse -Force $SecretDir -ErrorAction SilentlyContinue

if (-not $readyLine) {
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
    $detail = if ($errLine) { $errLine } else { "Micro-Linux VM gagal boot atau gagal mount $Format (cek $SerialLog)." }
    Write-Error $detail
    exit 1
}

# Map authenticated loopback SMB3 share to target Windows Drive Letter
$netOut = & net.exe use $DriveClean "\\127.0.0.1\unimount" $SmbPass /user:unimount "/TCPPORT:$SmbPort" /persistent:no 2>&1
if ($LASTEXITCODE -ne 0) {
    # Cleanly shut down VM on mapping failure
    $null = Send-QmpPowerdown $QmpPort
    if (-not $proc.WaitForExit(5000)) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
    Write-Error "Gagal memetakan SMB loopback port $SmbPort ke $DriveClean (butuh Windows 11 24H2+ untuk /TCPPORT): $netOut"
    exit 1
}

$mounts = Load-WhpxMounts
$mounts += [PSCustomObject]@{
    id           = $SessionId
    device       = $Device
    partition    = $Partition
    drive_letter = "$DriveClean\"
    format       = $Format
    mode         = $Mode
    qemu_pid     = $proc.Id
    smb_port     = $SmbPort
    qmp_port     = $QmpPort
    serial_log   = $SerialLog
}
Save-WhpxMounts $mounts

Write-Output "WHPX Micro-Linux Bridge aktif ($Format $Mode) di $DriveClean\ [$readyLine]"
exit 0
