# UniMount for Windows Native (Modern & Legacy/Classic Editions)

> **100% Feature Parity with macOS v1.0.0 · Strict Non-WSL Architecture (0% WSL2 Dependency) · 32-bit (`x86`) & 64-bit (`x64`) from Windows XP SP3 to Windows 11**

---

## 🎯 Dual-Edition Windows Distribution Matrix

To cover every Windows generation cleanly without sacrificing modern UI or retro compatibility, UniMount ships **two native Windows editions** sharing the same local HTTP JSON API (`127.0.0.1:19845/api`), `config.json`, 64KB Magic-Bytes engine, Raw Superblock Inspector, and CLI contract:

| Edition | Supported Windows Versions | Architectures | Tech Stack | Installer / Artifacts |
| :--- | :--- | :---: | :--- | :--- |
| **Modern Edition** (`windows/`) | **Windows 10 & Windows 11** | **64-bit (`x64`) & 32-bit (`x86`)** | Rust + Tauri v2 (Edge WebView2) + Windows Service (`PRESHUTDOWN`) | `UniMount-1.0.0-x64.msi`, `UniMount-1.0.0-x86.msi` |
| **Legacy / Classic Edition** (`windows-legacy/`) | **Windows XP SP3, Vista, Windows 7, 8, 8.1** *(also runs ultra-light on Win 10/11!)* | **32-bit (`x86`) & 64-bit (`x64`)** | Pure C++17 Win32 (`_WIN32_WINNT=0x0501`, static CRT, zero WebView2, zero .NET, zero PowerShell) + NT 5.1 Service + WinSock2 API | `UniMount-1.0.0-Legacy-x86.msi` (`InstallerVersion=301`), `UniMount-1.0.0-Legacy-x64.msi`, Portable `.zip` |

---

## 🏗 Modern Edition Architecture Overview

UniMount for Windows is engineered natively in **Rust** with **Tauri v2 (Edge WebView2)** and a **Privileged Windows Service**, sharing the exact same local HTTP JSON API (`127.0.0.1:19845/api`) and zero-dependency Control Center UI (`app/ui/`) as macOS.

| Component | Binary | Path | Purpose |
| :--- | :--- | :--- | :--- |
| **Core Multi-Engine Library** | `unimount-core` | [`windows/crates/unimount-core`](../windows/crates/unimount-core) | 64KB Magic-Bytes Detector, Raw Superblock Inspector, GPT UUID Naming, Mount/Unmount Dispatcher, Write-Blocker, Crypto, Images/CoW, Benchmark, Debug Bundle |
| **Privileged Windows Service** | `unimountd.exe` | [`windows/crates/unimount-service`](../windows/crates/unimount-service) | Runs as `LocalSystem` (`UniMountService`) with `SERVICE_ACCEPT_PRESHUTDOWN` safe unmount guard & HTTP API (`127.0.0.1:19845`) |
| **Native Desktop App & Tray** | `UniMount.exe` | [`windows/crates/unimount-app`](../windows/crates/unimount-app) | Tauri v2 + built-in Edge WebView2 Control Center, Native Menu Bar (`Ctrl+1..5`), Dynamic System Tray (Profiles & Recent/Pinned Images), Explorer File Associations |
| **Official CLI** | `unimount.exe` | [`windows/crates/unimount-cli`](../windows/crates/unimount-cli) | 100% CLI parity (`--json`, `--quiet`, POSIX exit codes `0`–`5`, PowerShell/Bash/Zsh/Fish completions) |
| **Enterprise MSI Installer** | `UniMount-1.0.0-x64.msi` | [`windows/installer/wix/UniMount.wxs`](../windows/installer/wix/UniMount.wxs) | WiX Toolset v4/v5 `perMachine` MSI with Service registration, System `PATH`, Explorer right-click Context Menu, and GPO silent deploy support |

---

## ⚙️ Strict Non-WSL Filesystem & Image Engine Matrix

UniMount on Windows has **zero dependency on WSL2**:

| Filesystem / Format | Engine (Strict Non-WSL) | Mode |
| :--- | :--- | :--- |
| **NTFS, exFAT, FAT32, ReFS** | Windows Native Kernel (`ntfs.sys` / `Set-Partition`) | Full R/W + Kernel Read-Only Write-Blocker |
| **EXT2 / EXT3 / EXT4** | **Ext2Fsd** (`ext2fsd.sys`) / **WinFsp** `fuse2fs.exe` / QEMU WHPX Bridge | Full R/W + `e2fsck -p` |
| **Btrfs** | **WinBtrfs** (`btrfs.sys`, signed open-source kernel driver) / QEMU WHPX Bridge | Full Native R/W in Explorer |
| **OpenZFS** | **OpenZFS on Windows** (`zpool.exe` / `OpenZFS.sys`) | Full Native Pool Import/Export |
| **FreeBSD UFS2** | **WinFsp** `fuse-ufs.exe` / QEMU WHPX Bridge | R/W or R/O |
| **XFS, F2FS, Haiku BFS, APFS, HFS+** | **WinFsp** FUSE drivers & **QEMU WHPX Micro-Linux Bridge** (`-accel whpx`) | R/W or R/O |
| **BitLocker** | **Windows Native `manage-bde.exe`** (Password & 48-digit Recovery Key) | Native R/W or R/O |
| **VeraCrypt (`.hc`/`.tc`)** | **Native `VeraCrypt.exe`** | Native R/W or R/O |
| **LUKS / LUKS2** | **QEMU WHPX Micro-Linux Bridge** (`cryptsetup`, 0% WSL2) | R/W or R/O |
| **`.iso`, `.vhd`, `.vhdx`** | **Windows Native VirtDisk** (`Mount-DiskImage`) + **Differencing VHDX CoW Overlay** | R/O, R/W, CoW (`discard`/`commit`) |
| **`.qcow2`, `.vmdk`, `.vdi`** | **`qemu-img.exe`** + VirtDisk + CoW Overlay + Quick Convert | R/O, CoW, Convert |
| **`.img`, `.raw`, `.dd`, `.e01`** | **Arsenal Image Mounter (`aim_cli.exe`)** / **ImDisk** / `ewfmount.exe` | Multi-Partition & Forensic R/O |
| **`.wim`, `.esd`** | **Native Windows `dism.exe /Mount-Wim`** / `wimlib-imagex.exe` | Native R/O or R/W |
| **`.zip`, `.tar*`, `.ova`, `.ipsw`, `.7z`, `.rar`, `.dmg`** | **Windows built-in `tar.exe` (`bsdtar`)** / **`7z.exe`** / WinFsp `fuse-archive` | R/O Browse |

---

## 📦 Enterprise MSI Installation & GPO Deployment

### Interactive Install
Double-click `UniMount-1.0.0-x64.msi` to install into `C:\Program Files\UniMount\`, register & start `UniMountService`, add `unimount.exe` to System `PATH`, and enable Explorer right-click *"Mount with UniMount"*.

### Silent Enterprise / GPO Deployment
```powershell
# Silent unattended install with log file
msiexec /i UniMount-1.0.0-x64.msi /qn /norestart /l*v C:\Windows\Temp\unimount-install.log

# Silent uninstall
msiexec /x UniMount-1.0.0-x64.msi /qn /norestart
```

### 1-Click Strict Non-WSL Driver Setup (Admin PowerShell)
```powershell
# Install WinFsp + QEMU WHPX + 7-Zip + VeraCrypt + Disable Fast Startup for safe dual-boot
powershell -ExecutionPolicy Bypass -File "C:\Program Files\UniMount\scripts\install-drivers.ps1" -IncludeOptionalTools -DisableFastStartup
```

### Enable PowerShell Autocomplete
```powershell
unimount completions powershell | Out-String | Invoke-Expression
# To persist in every PowerShell session:
Add-Content $PROFILE 'unimount completions powershell | Out-String | Invoke-Expression'
```

---

## 🛠 Building from Source on Windows

Prerequisites on Windows 10/11 (x64):
1. [Rustup](https://rustup.rs/) (`stable-x86_64-pc-windows-msvc`) + Visual Studio Build Tools (C++ workload)
2. [.NET SDK](https://dotnet.microsoft.com/) + WiX Toolset CLI:
   ```powershell
   dotnet tool install --global wix --version 5.0.0
   wix extension add -g WixToolset.UI.wixext/5.0.0
   ```

Run the automated Modern Edition build & MSI packager (64-bit or 32-bit):
```powershell
.\windows\installer\scripts\build-windows.ps1 -Version 1.0.0 -Arch x64
.\windows\installer\scripts\build-windows.ps1 -Version 1.0.0 -Arch x86
```

Outputs:
- `dist\UniMount-1.0.0-x64.msi` / `dist\UniMount-1.0.0-x86.msi`
- `dist\SHA256SUMS-windows.txt`

---

## 🖥 Building Legacy / Classic Edition (Windows XP SP3 -> Windows 11, 32-bit & 64-bit)

```powershell
# 32-bit x86 (Windows XP SP3 / Vista / Win 7 / Win 8 / Win 10 / Win 11)
.\windows-legacy\installer\build-legacy.ps1 -Version 1.0.0 -Arch x86

# 64-bit x64 (Windows XP x64 / Vista / Win 7 / Win 8 / Win 10 / Win 11)
.\windows-legacy\installer\build-legacy.ps1 -Version 1.0.0 -Arch x64
```

Outputs:
- `dist\UniMount-1.0.0-Legacy-x86.msi` & `dist\UniMount-1.0.0-Legacy-x86-Portable.zip`
- `dist\UniMount-1.0.0-Legacy-x64.msi` & `dist\UniMount-1.0.0-Legacy-x64-Portable.zip`

