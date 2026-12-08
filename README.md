<div align="center">
  <img src="app/ui/logo.png" alt="UniMount Logo" width="115" />
  <h1>UniMount</h1>
  <p><strong>Universal Partition Mounter, Forensic 0-Bit Write-Blocker, Encrypted Drive Unlocker, Copy-on-Write Image Engine &amp; Multi-Boot Protection Daemon for macOS &amp; Windows</strong></p>
  <p>
    <img src="https://img.shields.io/badge/macOS-11.0%2B-000000?logo=apple" alt="macOS 11+" />
    <img src="https://img.shields.io/badge/Windows-10%2F11%20Native%20(Rust%20%2B%20Tauri%20v2)-0078D6?logo=windows" alt="Windows 10/11 Native" />
    <img src="https://img.shields.io/badge/Filesystems-NTFS%20%7C%20EXT4%20%7C%20UFS2%20%7C%20ZFS%20%7C%20Btrfs%20%7C%20XFS-3b82f6" alt="Filesystems" />
    <img src="https://img.shields.io/badge/Crypto-BitLocker%20%7C%20LUKS2%20%7C%20VeraCrypt-10b981" alt="Crypto" />
    <img src="https://img.shields.io/badge/CLI-Unix%20Pro%20(%2D%2Djson)-f59e0b" alt="CLI" />
    <img src="https://img.shields.io/badge/License-MIT-6366f1" alt="License" />
  </p>
  <p>
    Created &amp; Engineered by <strong>Mochamad Syaiful Anwar</strong> (<a href="https://mosyans.web.id">mosyans.web.id</a>) ·
    Repository: <a href="https://github.com/mosyan/UniMount"><strong>github.com/mosyan/UniMount</strong></a>
  </p>
</div>

---

## 📖 Background & Why UniMount Exists

> *"Built out of real-world multi-OS tinkering — because one machine shouldn't need paid drivers or risky hacks just to read and write across operating systems."*

**UniMount** was born from the daily workflow of **Mochamad Syaiful Anwar** — a hands-on systems tinkerer (*opreker*) and multi-system enthusiast who regularly runs **macOS, Windows, Linux (Kali/Ubuntu/ChromeOS), FreeBSD, and Haiku** on the same physical machine, working heavily across both **GUI-based desktops** and **CLI-based server/terminal environments**.

On macOS, working across multi-boot partitions and virtual disk images has always been painful:
- macOS mounts **NTFS** as Read-Only (or fails silently when Windows Fast Startup leaves a dirty bit).
- **EXT2/3/4**, **FreeBSD UFS2**, **Btrfs**, **XFS**, and **OpenZFS** aren't natively writable in Finder.
- macOS silently pollutes foreign OS drives with `.DS_Store`, `.Spotlight-V100`, `.Trashes`, and `._*` AppleDouble files — which can corrupt Windows/Linux/Haiku multi-boot environments.
- Mounting **.qcow2**, **.vmdk**, **ChromeOS multi-partition `.img`**, or **BitLocker / LUKS2** encrypted volumes usually requires juggling half a dozen brittle terminal commands.

**UniMount** unifies all of this into a single, safe, open-source, **GUI + CLI** tool built for power users, sysadmins, DevOps engineers, and digital forensics analysts.

---

## 📸 Screenshots

| Control Center — Disks &amp; Partitions | Images, Archives &amp; CoW Overlay |
| :---: | :---: |
| <img src="docs/screenshots/SS1-Unimount.png" alt="Disks and Partitions" width="430" /> | <img src="docs/screenshots/SS2-Unimount.png" alt="Images and Archives" width="430" /> |
| **Per-UUID Rules &amp; Custom Icons** | **Multi-Engine &amp; Drivers Status** |
| <img src="docs/screenshots/SS3-UniMount.png" alt="Auto-Mount and Naming" width="430" /> | <img src="docs/screenshots/SS4-UniMount.png" alt="Engines and Drivers" width="430" /> |
| **Safety Guard &amp; Real-Time Audit Logs** | **About UniMount** |
| <img src="docs/screenshots/SS5-UniMount.png" alt="Safety Guard and Logs" width="430" /> | <img src="docs/screenshots/SS6-UniMount.png" alt="About UniMount" width="430" /> |

<details>
<summary><strong>📂 Live Finder Integration Proofs (FreeBSD UFS2, Kali Linux EXT4, Windows 11 NTFS)</strong></summary>
<br />
<table>
  <tr>
    <td align="center"><strong>FreeBSD (UFS2 R/W)</strong><br /><img src="docs/screenshots/SS7-UniMount-MountedUFS.png" width="280" /></td>
    <td align="center"><strong>Kali Linux (EXT4 R/W)</strong><br /><img src="docs/screenshots/SS8-UniMount-MountedEXT4.png" width="280" /></td>
    <td align="center"><strong>Windows 11 (NTFS R/W)</strong><br /><img src="docs/screenshots/SS9-UniMount-MountedNTFS.png" width="280" /></td>
  </tr>
</table>
</details>

---

## ✨ Complete Feature Matrix

### 1. Multi-OS Partition Mounting & Protection
- **Full Read-Write Support:** **NTFS** (`ntfs-3g`), **EXT2/3/4** (`fuse2fs` + `e2fsck`), **FreeBSD UFS2** (bundled `fuse-ufs`), **OpenZFS** (`zpool`), and **Btrfs/XFS** (via Micro-Linux HVF Bridge).
- **4-Layer Anti-macOS Junk & Multi-Boot Guard:**
  - Automatically blocks Spotlight (`mdutil -i off`, `.metadata_never_index`) and `.fseventsd/no_log` on foreign OS drives.
  - Pre-unmount `dot_clean -m` + `/bin/sync` + safe shutdown guard (`LaunchDaemon` `ExitTimeOut` + `AbandonProcessGroup`) so multi-boot partitions never suffer dirty-journal corruption on Mac reboot/shutdown.
- **Per-UUID Rules & Smart Volume Naming:** Binds mount policies (`rw`, `ro`, `ask`, `ignore`), custom labels, GParted label auto-sync, custom OS Finder icons (`.VolumeIcon.icns` for Windows, Linux, FreeBSD, Haiku), and **Custom Symlink Pins** (e.g., `~/mnt/kali`) directly to each partition's `GPT UUID`.

### 2. Forensic & Reliability Tools
- **🛡 1-Click 0-Bit Write-Blocker (Strict Read-Only):** Locks any partition or profile to kernel/FUSE `rdonly, noatime` so not a single bit is modified — ideal for Digital Forensics and safe data recovery.
- **🩺 Smart Disk Doctor & Dirty Bit Fixer:** Detects Windows Fast Startup / hibernation dirty bits and ext4 journal issues, with 1-click **Safe Check / Repair** (`ntfsfix -d`, `e2fsck -p`).
- **🔒 Anti-Gagal Eject (`lsof` Blocker Detector):** Identifies exact PIDs/processes (`Finder`, `mds`, `Code`, shells) locking a volume and provides 1-click **Kill Lock & Safe Eject**.
- **📊 Drive Card Telemetry:** Displays active engine badge (`FUSE`, `ZFS`, `HVF-VM`, `Native`), capacity bar, live **S.M.A.R.T. SSD temperature** (`smartctl` + `AppleNVMeSMARTUserClient`), and **Quick I/O Benchmark** (`Sequential Read/Write MB/s`).

### 3. Encrypted Drives, Images, Archives & Copy-on-Write Overlay
- **🔐 Encrypted Drives:** Unlock **Windows BitLocker** (`dislocker`), **Linux LUKS / LUKS2** (`cryptsetup` via HVF Bridge), and **VeraCrypt** containers (`.hc`/`.tc`) directly into `/Volumes/`.
- **🧬 Temporary Writable Overlay (Copy-on-Write):** Mount Read-Only images with a temporary CoW overlay (`hdiutil -shadow` or `qemu-img` `.qcow2` overlay). Edit/delete files freely in Finder, then **Discard** (0 changes to original) or **Commit** on unmount.
- **📦 Universal Image & Archive Mounter + Magic-Bytes Detector:**
  - Reads the **first 64 KB + UDIF trailer** (never relying solely on file extensions) to accurately classify **QCOW2**, **VMDK**, **VDI**, **VHD/VHDX**, **ISO9660**, **SquashFS**, **EROFS**, **WIM**, **E01/Ex01**, **AFF**, **CHD**, **LUKS**, **BitLocker**, **GPT/MBR Raw**, **DMG/SparseImage**, **IPSW/OVA**, and **ZIP/TAR/GZ/XZ/ZST/BZ2/7z/RAR**.
  - Automatically handles multi-partition Linux/ChromeOS `.img` files via `hdiutil -nomount` + collision-safe mount points.
- **🔍 Image Inspector & Quick Convert:** Preview partition tables/archive contents before mounting, and convert between `.vmdk`, `.qcow2`, `.vdi`, `.raw`, and `.iso`.

### 4. Menu Bar, Control Center & Diagnostics
- **⚡ Mount Profiles (1-Click):** Switch between **🟢 Normal Mode**, **🛡 Forensic / Safe Mode** (forces Strict R/O everywhere), and **🧹 Minimalist Mode** (hides `EFI`, `MSR`, and `Recovery` partitions).
- **📌 Recent & Pinned Images:** Quick-access list of up to 10 recently mounted images with Pin/Unpin in both Menu Bar and Control Center.
- **📦 Export Debug Bundle (`.zip`):** One-click diagnostic packager bundling `unimountd.log`, macOS/engine versions, `diskutil list`, active mounts, and JSON state for easy GitHub Issues reporting.

---

## ⚖️ FUSE Architecture & Licensing (Mac Intel & Apple Silicon)

UniMount supports a **Hybrid Dual-Mode** FUSE strategy so it remains **100% open-source, free (Rp 0), and legally redistributable**:

- **Kext-less Mode (Recommended for Apple Silicon M1–M4 & Public Distribution):** Works with **FUSE-T** (`brew install --cask macos-fuse-t/homebrew-cask/fuse-t`) and Apple's native **Loopback NFSv4** (`/sbin/mount_nfs`), requiring **0% kernel extensions** and no Recovery Mode changes.
- **Optional macFUSE Mode:** UniMount never bundles or redistributes proprietary `macFUSE` v4/v5 installers in its public repo or `.pkg`/`.dmg`. If you already have `macFUSE` installed on your Mac (e.g. via `brew install --cask macfuse`), UniMount automatically detects and uses it for direct local VFS performance.

---

## 📦 Installation

### Option 1: Homebrew Tap (CLI + Completions + Man Page + GUI Cask)

```zsh
brew tap mosyan/unimount
brew install unimount-rust          # macOS Native Rust Universal2 CLI + Daemon (Recommended)
brew install --cask unimount-rust   # macOS Native Rust Universal2 GUI App & Menu Bar
# Legacy v1.0 Ruby Edition:
brew install unimount               # Official CLI + man page + Zsh/Bash/Fish completions
brew install --cask unimount        # (Optional) UniMount.app GUI & Menu Bar
```

### Option 2: macOS Installer (`.pkg` / `.dmg`)

Download from GitHub Releases (or build locally into `dist/`):
- **PKG Installer:** `UniMount-1.0.0.pkg`
- **DMG Drag-and-Drop:** `UniMount-1.0.0.dmg` → drag `UniMount.app` to `/Applications`

### Option 3: Local CLI Symlink (From Source)

```zsh
sudo ./scripts/install-cli.sh
```

### Option 4: Windows Native (Enterprise MSI Installer · Strict Non-WSL)

Built natively in **Rust + Tauri v2 (Edge WebView2) + Windows Service (`PRESHUTDOWN` Guard)** with **WiX Toolset Enterprise MSI** deployment and **0% WSL2 dependency**:

```powershell
# Interactive or silent GPO/Enterprise MSI install
msiexec /i UniMount-1.0.0-x64.msi /qn /norestart

# Optional 1-click Non-WSL driver setup (WinFsp, QEMU WHPX, 7-Zip, VeraCrypt, Fast Startup Guard)
powershell -ExecutionPolicy Bypass -File "C:\Program Files\UniMount\scripts\install-drivers.ps1" -IncludeOptionalTools -DisableFastStartup

# Enable PowerShell CLI autocomplete
unimount completions powershell | Out-String | Invoke-Expression
```

📘 **Complete Windows Native & WiX MSI Guide:** [`docs/WINDOWS_GUIDE.md`](docs/WINDOWS_GUIDE.md)

---

## 💻 Official CLI (`unimount`) — Built for Sysadmins & DevOps

```zsh
# System & Environment Diagnostics (ala brew doctor)
unimount doctor
unimount doctor --json

# Machine-readable JSON for Python / Bash / jq automation
unimount ls --json
unimount status --json | jq '.partitions[] | {bsd: .bsd_name, fs: .filesystem, mp: .mount_point}'

# Mount, Unmount, Write-Blocker & Mount Profiles
unimount mount WINDOWS_11 --rw
unimount unmount WINDOWS_11             # or: unimount eject WINDOWS_11
unimount write-blocker disk0s9 on
unimount profile forensic

# Disk Doctor, Lock Inspector & Encrypted Unlock
unimount doctor disk0s4
unimount repair disk0s4
unimount locks disk0s4
unimount kill-eject disk0s4
unimount unlock disk2s1 --type luks2 --ro

# Images, CoW Overlay, Inspector, Convert, Benchmark & Symlink Pin
unimount image inspect ~/Downloads/chromeos.img
unimount image mount ~/VMs/ubuntu.img --overlay
unimount image unmount ubuntu.img --discard
unimount image convert ~/VMs/disk.vmdk --to qcow2
unimount bench disk0s7
unimount rule set disk0s7 --symlink ~/mnt/kali --icon linux
unimount debug-bundle
```

### Shell Autocomplete (`zsh` / `bash` / `fish`)

```zsh
unimount completions zsh  > "${fpath[1]}/_unimount"
unimount completions bash > /usr/local/etc/bash_completion.d/unimount
unimount completions fish > ~/.config/fish/completions/unimount.fish
```

📘 **Complete CLI Field Manual:** [`docs/CLI_MANUAL.md`](docs/CLI_MANUAL.md) · `man unimount`

---

## 🏗 Project Architecture & Build from Source

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **Root LaunchDaemon** | `daemon/unimountd.rb` | Privileged disk, FUSE, crypto, Magic-Bytes, SMART, CoW & HTTP API (`127.0.0.1:19845`) |
| **Native Launcher & Tray** | `app/native/main.m` + `app/UniMountLauncher.jxa.js` | Cocoa Menu Bar, WKWebView Control Center, Profiles & Recent Images |
| **Control Center UI** | `app/ui/` | Zero-dependency HTML/CSS/JS dashboard with i18n (`EN`/`ID`) & Dark/Light themes |
| **Official CLI** | `bin/unimount` | Unix-grade CLI with `--json`, `--quiet`, POSIX exit codes (`0`–`5`) |
| **Homebrew Tap** | `homebrew-tap/` | Formula (`Formula/unimount.rb`) & Cask (`Casks/unimount.rb`) |
| **Build Scripts** | `scripts/` | `build-app.sh`, `build-pkg.sh`, `build-dmg.sh`, `install-all-root.sh`, `install-cli.sh` |

To build `.app`, `.pkg`, and `.dmg` from source:

```zsh
./scripts/build-app.sh
./scripts/build-pkg.sh
./scripts/build-dmg.sh
```

---

## 👥 Author & Maintainers

- **Author & Lead Engineer:** **Mochamad Syaiful Anwar** — [mosyans.web.id](https://mosyans.web.id)
- **Official Repository:** [github.com/mosyan/UniMount](https://github.com/mosyan/UniMount) ([@mosyan](https://github.com/mosyan))

Released under the **MIT License**.
