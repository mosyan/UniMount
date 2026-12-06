# UniMount Linux Native Guide (2-Tier Universal: Modern 64-Bit + Legacy 32-Bit & Kernel 3.10/4.x+)

UniMount Linux Native brings 100% feature, GUI, CLI, API, and multi-boot safety parity with macOS & Windows UniMount — engineered as a **2-Tier, 1-Codebase Rust architecture** covering everything from brand-new 64-bit workstations (Kernel 6.x/7.x) down to **32-bit `i686`/`armv7` and legacy Linux distributions (Kernel 3.10/4.x+, Debian 9, Ubuntu 16.04, CentOS 7, Devuan, antiX, Alpine)**.

---

## 2-Tier Architecture (1 Codebase, Zero Compromises)

| Tier | Target Systems & Kernels | Core (`unimount` + `unimountd`) | GUI Interface | Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1 — Modern 64-Bit Desktop** (`unimount`) | `x86_64`, `aarch64` • Kernel 5.x–7.x • Ubuntu 22.04+, Debian 12+, Kali, Fedora, Arch, Void | **Static `musl` binary** (0 glibc deps) | Native **Tauri v2** Desktop Control Center + 4-Step Setup Wizard + Embedded Web UI | `webkit2gtk-4.1`, `gtk3`, `fuse3 \| fuse` |
| **Tier 2 — Universal 32/64-Bit & Legacy / Server** (`unimount-core` / `-static`) | `x86_64`, `aarch64`, **`i686` (32-bit)**, **`armv7` (32-bit)** • **Kernel 3.10 / 4.x+** • CentOS 7, Debian 9–11, Ubuntu 16.04–20.04, Devuan, antiX, MX Linux, Alpine, Headless Servers | **Static `musl` binary** (0 glibc deps, `statvfs64`, `lsblk -P`/sysfs fallback) | **Embedded Modern Web Control Center** (`unimount web` / `http://127.0.0.1:19845/ui/` — exact Obsidian Dark/Light UI in Chromium `--app` or any browser!) | **ZERO glibc, ZERO WebKit2GTK, ZERO GTK3!** |

---

## Key Linux-Native Capabilities

- **Direct Kernel & FUSE2/3 Mounting (Kernel 3.10 → 7.x):**
  - `ext2/3/4`, `btrfs` (auto-drops `nologreplay` on Kernel < 4.5), `xfs`, `f2fs`
  - `ntfs3` (auto-drops `windows_names` on Kernel 5.15–6.1) + `ntfs-3g` fallback (auto-drops `big_writes` on FUSE3) + Windows Fast Startup hibernation probe (`ntfs-3g.probe`)
  - `exfat` (Kernel 5.7+ or automatic `mount.exfat-fuse` fallback on Kernel 3.x/4.x), `vfat`, `hfsplus` (safe-RO fallback for journaled HFS+), `apfs-fuse` (R/O) / `kernel:apfs`, `ufs` / `fuse-ufs`, `befs`, and targeted `OpenZFS` pool import/export.
- **True Kernel 0-Bit Write-Blocker:** Enforces `ioctl(BLKROSET, 1)` (portable `libc::Ioctl` across 32/64-bit glibc & musl) plus `ro,noatime,norecovery` before mounting.
- **Unified Native Crypto:** Unlocks **LUKS/LUKS2**, **BitLocker** (`cryptsetup bitlk` with automatic `dislocker` fallback for `cryptsetup < 2.3.0`), **VeraCrypt/TrueCrypt** (`veracrypt` / `cryptsetup tcrypt`), and **Apple FileVault** (`apfs-fuse`) via `stdin` pipes + volatile secret zeroization.
- **Zero-Copy Disk Images & Native CoW Overlays:** `losetup --partscan`, `qemu-nbd` + `partprobe`/`udevadm settle`, native `qcow2` Copy-on-Write overlays (Discard vs Forensic-guarded Commit), `wimlib-imagex`, `dmg2img`, `iat`, `chdman`, SquashFS/EROFS/AppImage, forensic `E01`/`AFF`, and archives.
- **Hardened Multi-Boot & Security Guards:**
  - **60s Pre-Shutdown & Sleep Guard** (`systemd-inhibit --mode=delay` + `systemd-logind`/`elogind` D-Bus `PrepareForShutdown`/`PrepareForSleep` + `SIGTERM` + `AtomicBool` single-unmount guard).
  - **Write-Ahead Crash Sentinel** (`/var/lib/unimount/mounted_sentinel.json`) with live-mount skip guard before `e2fsck -p -E journal_only`.
  - **15s Periodic RW `syncfs()` Watchdog** and **60s UniMount-scoped Zombie FUSE Cleaner**.
  - **Hardened Loopback API & IPC:** `0o640` `root:<auth_gid>` 256-bit `api.token`, `SO_PEERCRED` Unix socket (`0o660`, bounded 4-worker pool), and `HttpOnly; SameSite=Strict` cookie auth for the Embedded Web UI.
- **Init-System Agnostic:** Ships native units for **systemd**, **OpenRC** (Alpine/Gentoo), **runit** (Void), and **SysVinit** (Devuan/antiX/MX Linux/CentOS 6).

---

## Installation Matrix (Modern 64-Bit & Legacy 32-Bit)

| Distribution / Format | Modern 64-Bit Desktop | 32-Bit (`i686`/`armv7`) / Legacy Kernel 3.10–4.x / Server |
| :--- | :--- | :--- |
| **Debian / Ubuntu / Kali / Mint / Devuan (`.deb`)** | `sudo apt install ./unimount_1.0.0_amd64.deb` | `sudo dpkg -i unimount-core_1.0.0_i386.deb` (or `_amd64.deb`, `_armhf.deb`, `_arm64.deb`) |
| **Fedora / RHEL / CentOS 7 / Rocky / openSUSE (`.rpm`)** | `sudo dnf install ./unimount-1.0.0-1.x86_64.rpm` | `sudo rpm -Uvh unimount-core-1.0.0-1.i686.rpm` (or `.x86_64.rpm`) |
| **Arch / Manjaro / CachyOS (`.pkg.tar.zst`)** | `sudo pacman -U unimount-1.0.0-1-x86_64.pkg.tar.zst` | `unimount web` supported out-of-the-box |
| **Alpine Linux (`.apk` + OpenRC)** | `sudo apk add --allow-untrusted unimount-*.apk` | `arch="x86_64 aarch64 x86 armv7"` (CLI + OpenRC + Web UI) |
| **Void Linux (`.xbps` + runit)** | `sudo xbps-install --repository=. unimount` | Static musl core + runit + Web UI |
| **Flatpak (`.flatpak`)** | `flatpak install UniMount-1.0.0-linux-x86_64.flatpak` | Includes 1-click host static `unimountd` helper |
| **Snap (`.snap`, classic)** | `sudo snap install --classic --dangerous unimount_1.0.0_x86_64.snap` | Includes `unimount`, `unimount-webui`, `unimount-gui` |
| **AppImage (`.AppImage`)** | `./UniMount-1.0.0-linux-x86_64.AppImage` | Auto-falls back to `--web` if WebKit2GTK missing (`--cli`, `--web`) |
| **Universal Self-Extracting (`.run`, POSIX sh)** | `./UniMount-1.0.0-linux-x86_64.run` | `./UniMount-1.0.0-linux-i686-static.run --cli` (zero bash/glibc deps) |
| **Portable Archive (`.tar.xz` / `.tar.gz`)** | `tar -xf unimount-1.0.0-linux-x86_64.tar.xz && sudo sh ./install.sh` | `tar -xf unimount-1.0.0-linux-i686-static.tar.xz && sudo sh ./install.sh --cli` |

### Launching the Embedded Modern Web Control Center (Tier 2 / Remote SSH)

```bash
# Local desktop (opens standalone Chromium --app window or default browser):
unimount web

# Headless server over SSH port-forwarding:
ssh -L 19845:127.0.0.1:19845 user@server
unimount web --print-url
```

---

## Building From Source

```bash
# 1. Add static musl targets (64-bit & 32-bit)
rustup target add x86_64-unknown-linux-musl i686-unknown-linux-musl

# 2. Optional: install Tauri v2 GUI dev libs (Debian/Ubuntu/Kali)
sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev pkg-config patchelf

# 3. Build static musl core (64-bit + 32-bit) + Tauri v2 GUI + all native packages
bash linux/packaging/build-linux.sh 1.0.0 x86_64
```
