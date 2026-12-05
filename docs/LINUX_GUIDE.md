# UniMount Linux Native Guide (Rust + Tauri v2)

UniMount Linux Native brings 100% feature, GUI, CLI, API, and multi-boot safety parity with macOS & Windows UniMount — supercharged with direct Linux kernel filesystem power, zero micro-VM overhead, kernel `BLKROSET` 0-bit write-blocking, unified `dm-crypt` decryption, and universal multi-distro packaging.

---

## Key Linux-Native Capabilities

- **Direct Kernel & FUSE3 Mounting:** `ext2/3/4`, `btrfs`, `xfs`, `f2fs`, `ntfs3` (with `ntfs-3g` fallback & Windows Fast Startup hibernation probe), `exfat`, `vfat`, `hfsplus`, `apfs-fuse` / `apfs`, `ufs` / `fuse-ufs`, `befs`, and `OpenZFS`.
- **True Kernel 0-Bit Write-Blocker:** Enforces `ioctl(BLKROSET, 1)` on block devices plus `ro,noatime,norecovery`/`noload` before mounting, with atomic rollback on failure.
- **Unified Native Crypto (`cryptsetup`):** Unlocks **LUKS/LUKS2**, **BitLocker (`bitlk`)**, **VeraCrypt/TrueCrypt (`tcrypt`)**, and **Apple FileVault (`apfs-fuse`)** via `stdin` pipes (zero `argv` exposure + volatile memory zeroization).
- **Zero-Copy Disk Images & Native CoW Overlays:** `losetup --partscan` for multi-partition `.img`/`.raw`/`.dd`/`.iso`, `qemu-nbd` for `.qcow2`/`.vmdk`/`.vdi`/`.vhd`/`.vhdx`, native `qcow2` Copy-on-Write overlays (Discard vs Forensic-guarded Commit), SquashFS/EROFS/AppImage, forensic `E01`/`AFF`, and archives.
- **Multi-Boot & Power-Loss Guards:**
  - **60s Pre-Shutdown & Sleep Guard** (`systemd-logind`/`elogind` D-Bus `PrepareForShutdown`/`PrepareForSleep` + `SIGTERM` + `TimeoutStopSec=60s` + `KillMode=process`).
  - **Write-Ahead Crash Sentinel** (`/var/lib/unimount/mounted_sentinel.json`) with startup recovery, safe EXT3/EXT4 journal-only replay (`e2fsck -p -E journal_only`), and `CRASH_GUARD_UUIDS` Safe-RO hold.
  - **15s Periodic RW `syncfs()` Watchdog** and **60s Zombie FUSE Cleaner**.
  - **Recursive Host OS Protection:** Automatically protects `/`, `/boot`, `/boot/efi`, `/usr`, `/var`, `/home`, active swap, and all backing slaves behind LVM/dm-crypt/MD/Btrfs/ZFS.
- **Init-System Agnostic:** Ships native units for **systemd**, **OpenRC** (Alpine), and **runit** (Void), plus Polkit (`pkexec`) policy.

---

## Installation Matrix (CLI & GUI)

| Distribution / Format | CLI Installation | GUI Installation |
| :--- | :--- | :--- |
| **Debian / Ubuntu / Kali / Mint (`.deb`)** | `sudo apt install ./unimount_1.0.0_amd64.deb` | Double-click via GNOME Software / Discover / GDebi |
| **Fedora / RHEL / openSUSE (`.rpm`)** | `sudo dnf install ./unimount-1.0.0-1.x86_64.rpm` | Double-click via GNOME Software / Discover |
| **Arch / Manjaro / CachyOS (`.pkg.tar.zst`)** | `sudo pacman -U unimount-1.0.0-1-x86_64.pkg.tar.zst` | Pamac / Octopi |
| **Alpine Linux (`.apk` + OpenRC)** | `sudo apk add --allow-untrusted unimount-*.apk` | `unimount-setup` GUI Wizard |
| **Void Linux (`.xbps` + runit)** | `sudo xbps-install --repository=. unimount` | OctoXBPS / `unimount-setup` |
| **Flatpak (`.flatpak`)** | `flatpak install UniMount-1.0.0-linux-x86_64.flatpak` | Double-click in GNOME Software / Discover (includes 1-click host `unimountd` helper) |
| **Snap (`.snap`, classic)** | `sudo snap install --classic --dangerous unimount_1.0.0_x86_64.snap` | Ubuntu App Center / Snap Store |
| **AppImage (`.AppImage`)** | `chmod +x UniMount-*.AppImage && ./UniMount-*.AppImage --cli doctor` | Double-click directly |
| **Portable Archive (`.tar.gz` / `.tar.xz`)** | `tar -xf unimount-*.tar.xz && sudo ./install.sh --cli` | `./install.sh --gui` (launches 4-step Setup Wizard) |
| **Universal Self-Extracting (`.run`)** | `chmod +x UniMount-*.run && ./UniMount-*.run --cli` | Double-click (auto-launches 4-step GUI Wizard on desktop) |
| **Universal Smart Script (`.sh`)** | `bash install-unimount.sh --cli` | `bash install-unimount.sh --gui` |

---

## Building From Source

```bash
# 1. Install Rust stable + Linux Tauri v2 build dependencies (Debian/Ubuntu/Kali example)
sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev pkg-config patchelf

# 2. Run tests and build all binaries + local packages
bash linux/packaging/build-linux.sh 1.0.0 x86_64
```
