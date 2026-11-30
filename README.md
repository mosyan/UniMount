<div align="center">
  <img src="app/ui/logo.png" alt="UniMount Logo" width="110" />
  <h1>UniMount</h1>
  <p><strong>Universal Partition Mounter, Forensic 0-Bit Write-Blocker, Encrypted Drive Unlocker, Image CoW Overlay &amp; Multi-Boot Daemon for macOS</strong></p>
  <p>
    <img src="https://img.shields.io/badge/macOS-11.0%2B-000000?logo=apple" alt="macOS 11+" />
    <img src="https://img.shields.io/badge/Filesystems-NTFS%20%7C%20EXT4%20%7C%20UFS2%20%7C%20ZFS-3b82f6" alt="Filesystems" />
    <img src="https://img.shields.io/badge/Crypto-BitLocker%20%7C%20LUKS2%20%7C%20VeraCrypt-10b981" alt="Crypto" />
    <img src="https://img.shields.io/badge/CLI-Unix%20Pro%20(%2D%2Djson)-f59e0b" alt="CLI" />
    <img src="https://img.shields.io/badge/License-MIT-6366f1" alt="License" />
  </p>
</div>

---

## ✨ Why UniMount?

**UniMount** bridges macOS with Windows, Linux, FreeBSD, and Haiku partitions — plus virtual disk images, compressed archives, and encrypted volumes — through a native **Cocoa Menu Bar + Control Center UI**, a passwordless **Root LaunchDaemon (`unimountd`)**, and a Unix-grade **`unimount` CLI**.

### Core Capabilities

- **Full Read-Write Multi-OS Partitions**: Native-speed R/W for **NTFS** (`ntfs-3g`), **EXT2/3/4** (`fuse2fs` + `e2fsck`), **UFS2** (bundled `fuse-ufs`), **OpenZFS**, and **Btrfs/XFS** (via Micro-Linux HVF Bridge).
- **🛡 Forensic 0-Bit Write-Blocker**: Lock any drive or profile into kernel/FUSE Strict Read-Only (`rdonly, noatime`) so not a single bit is altered during inspection.
- **🔐 Encrypted Drives**: Unlock **Windows BitLocker** (`dislocker`), **Linux LUKS / LUKS2** (`cryptsetup` via HVF Bridge), and **VeraCrypt** containers directly into `/Volumes/`.
- **🧬 Temporary Writable Overlay (Copy-on-Write)**: Mount Read-Only images with a temporary CoW shadow/qcow2 overlay — edit or test freely in Finder, then **Discard** (0 changes to original) or **Commit** on unmount.
- **📦 Universal Image & Archive Mounter + Inspector**: Mount `.dmg`, `.iso`, `.img` (including multi-partition Linux/ChromeOS `.img`), `.qcow2`, `.vmdk`, `.vdi`, `.ipsw`, `.ova`, `.zip`, `.tar.zst`, `.7z`, `.rar`, `.e01` — plus **Image Inspector** & **Quick Convert**.
- **🩺 Smart Disk Doctor & Anti-Gagal Eject**: Detects Windows Fast Startup / Dirty Bit (`ntfsfix -d`, `e2fsck`), shows locking PIDs (`lsof`), and **Kill Lock & Safe Eject** in one click.
- **⚡ Mount Profiles & S.M.A.R.T.**: Switch between **Normal**, **Forensic / Safe**, and **Minimalist** (hide EFI/MSR/Recovery) modes, view live SSD temperature (`S.M.A.R.T.`), pin **Recent Images**, run **Quick I/O Benchmarks**, and **Export Debug Bundle (`.zip`)**.
- **⚙ Per-UUID Rules, Auto OS Icons & Symlink Pins**: Bind mount policies, custom labels, `.VolumeIcon.icns` (Windows/Linux/FreeBSD/Haiku), and custom symlinks (e.g. `~/mnt/kali`) to each partition's `GPT UUID`.

---

## 📦 Installation

### Option 1: Homebrew Tap (CLI + Completions + Man Page + App)

```zsh
brew tap mosyans/unimount
brew install unimount            # Installs `unimount` CLI, man page, Zsh/Bash/Fish completions
brew install --cask unimount     # (Optional) Installs UniMount.app GUI & Menu Bar
```

### Option 2: macOS Installer (`.pkg` / `.dmg`)

Download the latest release from `dist/UniMount-1.0.0.pkg` or `dist/UniMount-1.0.0.dmg`, drag `UniMount.app` to `/Applications`, and click **Install Drivers & Enable Daemon** (or run `sudo unimount setup`).

### Option 3: Local CLI Symlink (From Source)

```zsh
sudo ./scripts/install-cli.sh
```

---

## 💻 Official CLI (`unimount`) — Built for Sysadmins & DevOps

```zsh
# System & Environment Diagnostics (like brew doctor)
unimount doctor
unimount doctor --json

# Machine-readable JSON for Python / Bash / jq pipelines
unimount ls --json
unimount status --json | jq '.partitions[] | {bsd: .bsd_name, fs: .filesystem, mp: .mount_point}'

# Mount, Unmount & Forensic 0-Bit Write-Blocker
unimount mount WINDOWS_11 --rw
unimount write-blocker disk0s9 on
unimount profile forensic

# Disk Doctor, Lock Inspector & Encrypted Unlock
unimount doctor disk0s4
unimount repair disk0s4
unimount locks disk0s4
unimount kill-eject disk0s4
unimount unlock disk2s1 --type luks2 --ro

# Images, CoW Overlay, Inspector, Convert & Quick I/O Benchmark
unimount image inspect ~/Downloads/chromeos.img
unimount image mount ~/VMs/ubuntu.img --overlay
unimount image unmount ubuntu.img --discard
unimount image convert ~/VMs/disk.vmdk --to qcow2
unimount bench disk0s7
unimount debug-bundle
```

### Shell Autocomplete (`zsh` / `bash` / `fish`)

Tab-completes subcommands, flags, and live partitions (`/dev/disk*`, BSD names, labels, and GPT UUIDs):

```zsh
unimount completions zsh  > "${fpath[1]}/_unimount"
unimount completions bash > /usr/local/etc/bash_completion.d/unimount
unimount completions fish > ~/.config/fish/completions/unimount.fish
```

📘 **Full CLI Field Manual:** See [`docs/CLI_MANUAL.md`](docs/CLI_MANUAL.md) or run `man unimount`.

---

## 🏗 Architecture

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **Root LaunchDaemon** | `daemon/unimountd.rb` | Privileged disk, FUSE, crypto, SMART, CoW & HTTP API (`127.0.0.1:19845`) |
| **Native Launcher & Tray** | `app/native/main.m` + `app/UniMountLauncher.jxa.js` | Cocoa Menu Bar, WKWebView Control Center, Profiles & Recent Images |
| **Control Center UI** | `app/ui/` | Zero-dependency HTML/CSS/JS dashboard with i18n & Dark/Light themes |
| **Official CLI** | `bin/unimount` | Unix-grade CLI with `--json`, `--quiet`, POSIX exit codes (`0`–`5`) |
| **Homebrew Tap** | `homebrew-tap/` | Formula (`Formula/unimount.rb`) & Cask (`Casks/unimount.rb`) |

---

<div align="center">
  Created by <strong>Mosyans</strong> · <a href="https://mosyans.web.id">mosyans.web.id</a>
</div>
