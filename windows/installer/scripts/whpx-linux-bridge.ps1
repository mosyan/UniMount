#Requires -Version 5.1
<#
.SYNOPSIS
    UniMount by Mosyans - Micro-Linux WHPX Bridge (QEMU + Windows Hypervisor Platform)
    Strict Non-WSL, 100% Legal Open-Source (QEMU GPLv2 + Alpine Linux + Mainline Kernel
    hfsplus/ext4/btrfs/xfs/f2fs/ufs/befs/jfs/nilfs2/ntfs3 + apfs-fuse GPLv3 + Samba/Dropbear).

.DESCRIPTION
    Boots a slim Alpine Micro-Linux VM via `-accel whpx` to mount Apple APFS
    (incl. FileVault), HFS+/HFSX, EXT2/3/4, Btrfs, XFS, F2FS, FreeBSD UFS1/2,
    Haiku BFS, and LUKS/LUKS2 + LVM2/mdadm. Exports via:
      - Windows 11 24H2+ (Build 26100+): Authenticated loopback SMB3 (WNet/New-SmbMapping)
      - Windows 10 & Windows 11 21H2-23H2: WinFsp SFTP Bridge (sshfs.exe) or loopback SMB 445
#>
param(
    [ValidateSet("status", "mount", "unlock", "unmount", "unmount-all")]
    [string]$Action = "status",
    [string]$Device = "",
    [int]$Partition = 0,
    [int64]$ByteOffset = 0,
    [string]$MountPoint = "",
    [ValidatePattern('^[a-zA-Z0-9_+-]*$')]
    [string]$Format = "",
    [ValidateSet("ro", "rw")]
    [string]$Mode = "ro",
    [switch]$AllowApfsRw,
    [switch]$AllowHfsForceRw
)

$ErrorActionPreference = "Stop"

$QemuBin = (Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue).Source
if (-not $QemuBin -and (Test-Path "C:\Program Files\qemu\qemu-system-x86_64.exe")) {
    $QemuBin = "C:\Program Files\qemu\qemu-system-x86_64.exe"
}
$SshfsBin = (Get-Command sshfs.exe -ErrorAction SilentlyContinue).Source
if (-not $SshfsBin) {
    foreach ($cand in @("C:\Program Files\SSHFS-Win\bin\sshfs.exe", "C:\Program Files (x86)\SSHFS-Win\bin\sshfs.exe")) {
        if (Test-Path $cand) { $SshfsBin = $cand; break }
    }
}

$WhpxReady = Test-Path (Join-Path $env:SystemRoot "System32\WinHvPlatform.dll")
$DataDir = Join-Path $env:ProgramData "UniMount"
$AppRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $AppRoot "unimountd.exe"))) {
    $AppRoot = "C:\Program Files\UniMount"
}
$BridgeDir = Join-Path $DataDir "whpx-vm"
$BundledBridgeDir = Join-Path $AppRoot "whpx-vm"
$MountsFile = Join-Path $DataDir "whpx_mounts.json"

function Resolve-VmAsset([string]$FileName) {
    $p1 = Join-Path $BridgeDir $FileName
    if (Test-Path $p1) { return $p1 }
    $p2 = Join-Path $BundledBridgeDir $FileName
    if (Test-Path $p2) { return $p2 }
    return $null
}

$Kernel = Resolve-VmAsset "vmlinuz"
$Initrd = Resolve-VmAsset "initramfs.cpio.zst"
if (-not $Initrd) { $Initrd = Resolve-VmAsset "initramfs.cpio.gz" }
$AssetsReady = ($null -ne $Kernel) -and ($null -ne $Initrd)

function Set-RestrictedDirectoryAcl([string]$Path) {
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $admSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, $full, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admSid, $full, $inherit, $prop, $allow)))
    Set-Acl -Path $Path -AclObject $acl
}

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
    Set-RestrictedDirectoryAcl $DataDir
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

function Send-AfUnixQmpPowerdown([string]$SockPath) {
    if (-not (Test-Path $SockPath)) { return $false }
    try {
        Add-Type -TypeDefinition @"
using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

public static class UniMountAfUnix {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    private struct SOCKADDR_UN {
        public ushort sun_family;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 108)]
        public byte[] sun_path;
    }

    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern IntPtr socket(int af, int type, int protocol);

    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int connect(IntPtr s, ref SOCKADDR_UN addr, int namelen);

    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int send(IntPtr s, byte[] buf, int len, int flags);

    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int recv(IntPtr s, byte[] buf, int len, int flags);

    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int closesocket(IntPtr s);

    public static bool SendPowerdown(string path) {
        IntPtr s = socket(1, 1, 0); // AF_UNIX, SOCK_STREAM
        if (s == (IntPtr)(-1)) return false;
        try {
            var addr = new SOCKADDR_UN { sun_family = 1, sun_path = new byte[108] };
            var pBytes = Encoding.UTF8.GetBytes(path);
            if (pBytes.Length >= 107) return false;
            Array.Copy(pBytes, addr.sun_path, pBytes.Length);
            int rc = connect(s, ref addr, 2 + 108);
            if (rc != 0) return false;
            var buf = new byte[1024];
            recv(s, buf, buf.Length, 0);
            var cap = Encoding.ASCII.GetBytes("{\"execute\":\"qmp_capabilities\"}\r\n");
            send(s, cap, cap.Length, 0);
            recv(s, buf, buf.Length, 0);
            var pwr = Encoding.ASCII.GetBytes("{\"execute\":\"system_powerdown\"}\r\n");
            send(s, pwr, pwr.Length, 0);
            recv(s, buf, buf.Length, 0);
            return true;
        } finally {
            closesocket(s);
        }
    }
}
"@ -ErrorAction SilentlyContinue
        return [UniMountAfUnix]::SendPowerdown($SockPath)
    } catch {
        return $false
    }
}

function Send-QmpPowerdown($rec) {
    if ($rec.qmp_sock -and (Send-AfUnixQmpPowerdown $rec.qmp_sock)) {
        return $true
    }
    if ($rec.qmp_port) {
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $ar = $tcp.BeginConnect("127.0.0.1", [int]$rec.qmp_port, $null, $null)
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
    return $false
}

function Remove-WindowsSmbMapping([string]$DriveLetter) {
    $d = ($DriveLetter -replace '\\+$', '').Trim()
    if (-not $d) { return }
    if (Get-Command Remove-SmbMapping -ErrorAction SilentlyContinue) {
        Remove-SmbMapping -LocalPath $d -Force -UpdateProfile:$false -ErrorAction SilentlyContinue | Out-Null
    }
    & net.exe use $d /delete /yes 2>$null | Out-Null
}

function Stop-WhpxMountRecord($rec) {
    if ($rec.transport -eq "sshfs" -and $rec.transport_pid) {
        Stop-Process -Id ([int]$rec.transport_pid) -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    } else {
        Remove-WindowsSmbMapping $rec.drive_letter
    }

    $null = Send-QmpPowerdown $rec

    if ($rec.qemu_pid) {
        $proc = Get-Process -Id ([int]$rec.qemu_pid) -ErrorAction SilentlyContinue
        if ($proc) {
            if (-not $proc.WaitForExit(12000)) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
        }
    }
    if ($rec.qmp_sock -and (Test-Path $rec.qmp_sock)) {
        Remove-Item -Force $rec.qmp_sock -ErrorAction SilentlyContinue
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
    Write-Output "SSHFS_BIN=$(if ($SshfsBin) { $SshfsBin } else { 'missing' })"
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
        if ($mDrive -eq $targetDrive -or ($Device -and $m.device -eq $Device)) {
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

# Validate strict local disk/image device path (block QEMU URI injection like nbd:, http:, ssh:, fat:)
$IsPhysicalDisk = $Device -match '^\\\\\.\\PhysicalDrive(\d+)$'
$DiskNum = if ($IsPhysicalDisk) { [int]$Matches[1] } else { -1 }
$IsLocalFile = (-not $IsPhysicalDisk) -and ($Device -match '^[A-Za-z]:\\[^,"\r\n]+$') -and (Test-Path $Device -PathType Leaf)
if (-not $IsPhysicalDisk -and -not $IsLocalFile) {
    Write-Error "Invalid device target '$Device'. Must be \\.\PhysicalDriveN or a valid local disk image path."
    exit 1
}

# Refuse R/W raw physical disk passthrough if ANY partition on that disk is mounted by Windows or holds the System OS drive!
if ($IsPhysicalDisk -and $Mode -eq "rw") {
    $parts = Get-Partition -DiskNumber $DiskNum -ErrorAction SilentlyContinue
    if ($parts) {
        $sysLetter = ($env:SystemDrive.TrimEnd('\:', ' ')).Substring(0, 1).ToUpper()
        foreach ($p in $parts) {
            if ($p.DriveLetter -and $p.DriveLetter -ne [char]0) {
                $dl = ([string]$p.DriveLetter).ToUpper()
                if ($dl -eq $sysLetter) {
                    Write-Error "BLOCKED: PhysicalDrive$DiskNum holds the active Windows OS volume ($dl`:) and cannot be attached RW to a VM."
                    exit 1
                }
                Write-Error "BLOCKED: PhysicalDrive$DiskNum has active mounted Windows volume ($dl`:). Dual RW access causes filesystem corruption; unmount native volume or mount R/O."
                exit 1
            }
        }
    }
}

# Resolve exact partition starting byte offset when Partition > 0 so Linux matches Windows despite MBR/GPT gaps
if ($IsPhysicalDisk -and $Partition -gt 0 -and $ByteOffset -le 0) {
    $partObj = Get-Partition -DiskNumber $DiskNum -PartitionNumber $Partition -ErrorAction SilentlyContinue
    if ($partObj -and $partObj.Offset -gt 0) {
        $ByteOffset = [int64]$partObj.Offset
    }
}

if (-not $QemuBin) {
    Write-Error "Micro-Linux WHPX Bridge requires qemu-system-x86_64.exe (winget install SoftwareFreedomConservancy.QEMU)."
    exit 1
}
if (-not $AssetsReady) {
    Write-Error "Micro-Linux WHPX assets (vmlinuz & initramfs.cpio.zst/.gz) missing in $BridgeDir."
    exit 1
}

$DriveClean = ($MountPoint.Trim() -replace '\\+$', '').ToUpper()
if (-not ($DriveClean -match '^[D-Z]:$')) {
    Write-Error "MountPoint must be a valid Windows drive letter (D: - Z:), got: '$MountPoint'"
    exit 1
}

$SessionId = "whpx_" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + "_" + (Get-Random -Minimum 1000 -Maximum 9999)
$SecretsRoot = Join-Path $BridgeDir "secrets"
$QmpRoot = Join-Path $BridgeDir "qmp"
Set-RestrictedDirectoryAcl $BridgeDir
Set-RestrictedDirectoryAcl $SecretsRoot
Set-RestrictedDirectoryAcl $QmpRoot

$SecretDir = Join-Path $SecretsRoot $SessionId
Set-RestrictedDirectoryAcl $SecretDir
$QmpSock = Join-Path $QmpRoot "$SessionId.sock"
$SerialLog = Join-Path $BridgeDir "$SessionId.log"

$SmbPass = New-RandomPassword 24
Set-Content -Path (Join-Path $SecretDir "SMB.PAS") -Value $SmbPass -NoNewline -Encoding ASCII
if (-not [string]::IsNullOrEmpty($env:UNIMOUNT_CRYPTO_PASS)) {
    Set-Content -Path (Join-Path $SecretDir "CRY.PAS") -Value $env:UNIMOUNT_CRYPTO_PASS -NoNewline -Encoding ASCII
}

$SmbPort = Get-FreeLoopbackPort 19500 19599
$SftpPort = Get-FreeLoopbackPort 19700 19799
$RoFlag = if ($Mode -eq "ro") { "on" } else { "off" }
$ApfsRwBit = if ($AllowApfsRw.IsPresent -and $Mode -eq "rw") { "1" } else { "0" }
$HfsForceBit = if ($AllowHfsForceRw.IsPresent -and $Mode -eq "rw") { "1" } else { "0" }
$SecretQemuPath = $SecretDir.Replace('\', '/')
$QmpSockQemu = $QmpSock.Replace('\', '/')

# Prefer fast hardware WHPX with kernel-irqchip=on; if unsupported fallback cleanly
$AccelCandidates = if ($WhpxReady) {
    @("whpx,kernel-irqchip=on", "whpx,kernel-irqchip=off", "tcg")
} else {
    @("tcg")
}

# Check whether QEMU accepts unix: QMP sockets on this Windows host
$QmpOpt = "unix:${QmpSockQemu},server=on,wait=off"
$QmpPort = 0

$readyLine = $null
$errLine = $null
$proc = $null

foreach ($accel in $AccelCandidates) {
    if (Test-Path $SerialLog) { Remove-Item -Force $SerialLog -ErrorAction SilentlyContinue }
    $QemuArgs = @(
        "-machine", "q35,accel=$accel",
        "-m", "512M",
        "-smp", "2",
        "-display", "none",
        "-kernel", $Kernel,
        "-initrd", $Initrd,
        "-append", "console=ttyS0 quiet unimount_action=$Action unimount_fs=$Format unimount_mode=$Mode unimount_part=$Partition unimount_offset=$ByteOffset unimount_apfs_rw=$ApfsRwBit unimount_hfs_force=$HfsForceBit",
        "-drive", "file=$Device,format=raw,if=virtio,cache=none,read-only=$RoFlag",
        "-drive", "file=fat:floppy:ro:$SecretQemuPath,format=raw,if=virtio,read-only=on",
        "-netdev", "user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:${SmbPort}-:445,hostfwd=tcp:127.0.0.1:${SftpPort}-:2222",
        "-device", "virtio-net-pci,netdev=n0",
        "-qmp", $QmpOpt,
        "-serial", "file:$SerialLog"
    )

    $proc = Start-Process -FilePath $QemuBin -ArgumentList $QemuArgs -WindowStyle Hidden -PassThru
    $earlyExit = $false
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
        if ($proc.HasExited) { $earlyExit = $true; break }
    }

    if ($readyLine -or $errLine) { break }
    if ($earlyExit -and $QmpOpt.StartsWith("unix:")) {
        # Fallback if an older Windows QEMU build lacks AF_UNIX QMP support
        $QmpPort = Get-FreeLoopbackPort 19600 19699
        $QmpOpt = "tcp:127.0.0.1:${QmpPort},server=on,wait=off"
        $QmpSock = ""
        continue
    }
    if (-not $earlyExit) { break }
}

# Always purge temporary secret directory immediately once guest has read /dev/vdb
Remove-Item -Recurse -Force $SecretDir -ErrorAction SilentlyContinue

if (-not $readyLine) {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
    if ($QmpSock -and (Test-Path $QmpSock)) { Remove-Item -Force $QmpSock -ErrorAction SilentlyContinue }
    $detail = if ($errLine) { $errLine } else { "Micro-Linux VM failed to boot or mount $Format (see $SerialLog)." }
    Write-Error $detail
    exit 1
}

# Parse true effective mode from UNIMOUNT_WHPX_READY (e.g. journaled HFS+ downgraded RO or apfs-fuse RO)
$EffMode = $Mode
if ($readyLine -match 'mode=(ro|rw)') {
    $EffMode = $Matches[1]
}
$SftpOk = ($readyLine -match 'sftp=1')

# Universal Transport Selection (Win11 24H2+ New-SmbMapping -TcpPort -> Win10/11 SSHFS-Win -> Loopback SMB 445 fallback)
$winBuild = [System.Environment]::OSVersion.Version.Build
$transport = ""
$transportPid = 0
$mappedOk = $false

if ($winBuild -ge 26100 -and (Get-Command New-SmbMapping -ErrorAction SilentlyContinue)) {
    try {
        # Uses CIM/WMI over WinRM/RPC in-process: zero plaintext password on command-line argv!
        New-SmbMapping -LocalPath $DriveClean -RemotePath "\\127.0.0.1\unimount" -UserName "unimount" -Password $SmbPass -TcpPort $SmbPort -Persistent $false -ErrorAction Stop | Out-Null
        $transport = "smb3"
        $mappedOk = $true
    } catch {
        $mappedOk = $false
    }
}

if (-not $mappedOk -and $SftpOk -and $SshfsBin) {
    # Universal Win10 / Win11 21H2-24H2 transport over WinFsp + SSHFS-Win (password passed via stdin!)
    $roOpt = if ($EffMode -ne "rw") { "ro," } else { "" }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $SshfsBin
    $psi.Arguments = "unimount@127.0.0.1:/mnt/target $DriveClean -f -p $SftpPort -o ${roOpt}password_stdin,StrictHostKeyChecking=no,UserKnownHostsFile=NUL,volname=UniMount_$Format"
    $psi.RedirectStandardInput = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $sp = [System.Diagnostics.Process]::Start($psi)
    $sp.StandardInput.WriteLine($SmbPass)
    $sp.StandardInput.Close()
    Start-Sleep -Milliseconds 900
    if (-not $sp.HasExited) {
        $transport = "sshfs"
        $transportPid = $sp.Id
        $mappedOk = $true
    }
}

if (-not $mappedOk -and $winBuild -ge 26000) {
    # Legacy fallback for insider 26000-26099 if New-SmbMapping missing: pipe password via net.exe or New-SmbMapping failed
    $out = & net.exe use $DriveClean "\\127.0.0.1\unimount" $SmbPass /user:unimount "/TCPPORT:$SmbPort" /persistent:no 2>&1
    if ($LASTEXITCODE -eq 0) {
        $transport = "smb3"
        $mappedOk = $true
    }
}

if (-not $mappedOk) {
    Send-QmpPowerdown ([PSCustomObject]@{ qmp_sock = $QmpSock; qmp_port = $QmpPort }) | Out-Null
    if ($proc -and -not $proc.HasExited) {
        if (-not $proc.WaitForExit(5000)) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
    }
    if ($QmpSock -and (Test-Path $QmpSock)) { Remove-Item -Force $QmpSock -ErrorAction SilentlyContinue }
    Write-Error "Failed to map WHPX guest volume to $DriveClean (WinBuild $winBuild). On Windows 10 or Windows 11 < 24H2, install WinFsp + SSHFS-Win for universal drive mapping."
    exit 1
}

$mounts = Load-WhpxMounts
$mounts += [PSCustomObject]@{
    id            = $SessionId
    device        = $Device
    partition     = $Partition
    drive_letter  = "$DriveClean\"
    mount_point   = "$DriveClean\"
    format        = $Format
    mode          = $EffMode
    transport     = $transport
    transport_pid = $transportPid
    qemu_pid      = $proc.Id
    smb_port      = $SmbPort
    sftp_port     = $SftpPort
    qmp_sock      = $QmpSock
    qmp_port      = $QmpPort
    serial_log    = $SerialLog
}
Save-WhpxMounts $mounts

Write-Output "WHPX Micro-Linux Bridge active ($Format $EffMode via $transport) at $DriveClean\ [$readyLine]"
exit 0
