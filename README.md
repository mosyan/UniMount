<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="app/ui/logo_dark.png">
    <img src="app/ui/logo_light.png" alt="UniMount Logo" width="220" />
  </picture>
</p>

<h1 align="center">UniMount</h1>
<p align="center">
  <strong>Universal Partition Mounter &amp; Multi-Boot Protection Daemon for macOS</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-Monterey%2012%2B-blue?logo=apple" alt="macOS" />
  <img src="https://img.shields.io/badge/Architecture-x86__64%20%7C%20arm64-success" alt="Arch" />
  <img src="https://img.shields.io/badge/License-MIT-orange" alt="License" />
</p>

---

**UniMount** is an automated, multi-engine partition mounting system and privileged root daemon (`unimountd`) built for macOS (macOS 11 Big Sur through macOS 15+, tested on macOS Monterey 12+). It provides verified, out-of-the-box **Read-Write** access to **NTFS (Windows)**, **EXT2/EXT3/EXT4 (Linux)**, and **UFS/UFS2 (FreeBSD)** alongside native macOS filesystems (**APFS, HFS+, exFAT, FAT32**), with optional hooks for **OpenZFS** and a **Micro-Linux HVF Bridge**, while strictly enforcing a **4-Layer Anti-Junk & Filesystem Protection Guard** to prevent macOS from corrupting multi-boot environments.

---

## 📊 Filesystem Support Matrix

| Filesystem | Typical OS | Access Mode | Engine / Driver | Status |
| :--- | :--- | :--- | :--- | :--- |
| **NTFS** | Windows 10 / 11 | **Read-Write** | `ntfs-3g` (`2022.10.3`) + `ntfs-3g.probe` + `ntfsfix` | ✅ **Bundled & Verified** |
| **EXT2 / EXT3 / EXT4** | Linux (Kali, Ubuntu, etc.) | **Read-Write** | `fuse2fs` + `e2fsck` (`1.47.0`) | ✅ **Bundled & Verified** |
| **UFS / UFS2** | FreeBSD | **Read-Write** | Native macOS port `fuse-ufs` + `fuse-ufs.probe` | ✅ **Bundled & Verified** |
| **APFS / HFS+ / exFAT / FAT32** | macOS / Cross-Platform | **Read-Write** | Native macOS `diskutil` / DiskArbitration | ✅ **Native OS Support** |
| **ZFS** | FreeBSD / TrueNAS / Linux | **Read-Write** | OpenZFS on OS X (`zpool` / `zfs`) | ⚙️ **Optional** (Requires OpenZFS) |
| **Btrfs / XFS / F2FS / Haiku BFS** | Linux / Haiku OS | **Planned / Bridge** | Micro-Linux HVF Bridge (`qemu-system-x86_64`) | ⚙️ **Optional** (Requires QEMU) |

---

## 🌟 Core Highlights

- **🔒 Boot-Time Auto-Mount via GPT UUID:** Mounts internal and external partitions at system startup via a root `LaunchDaemon` (`com.mosyans.unimountd`). Partitions are tracked by **GPT Partition UUID** rather than `/dev/diskXsY`, remaining immune to device renumbering across reboots.
- **🖥️ Native Finder & Desktop Integration:** Foreign FUSE volumes (`ext4://`, `ufs://`, etc.) are registered with Darwin VFS attributes (`local`, `volname`, `fstypename`, `fsname`) so they appear cleanly on the macOS Desktop, in Finder Sidebar *Locations*, and in `disk` queries.
- **🏷️ Smart Label Sync (GParted Integration):** Automatically syncs volume mount points in `/Volumes/` with filesystem labels and GPT partition names, with graceful fallbacks (e.g., `WINDOWS_11`, `KALI_LINUX`, `FREEBSD`, `NTFS_disk0s6`).
- **🛌 Windows Fast Startup / Hibernation Guard:** Probes NTFS volumes with `ntfs-3g.probe --readwrite` before mounting. If Windows hibernation (`exitstatus == 14`) is detected, UniMount safely falls back to Read-Only (or blocks mounting if configured) to prevent NTFS MFT corruption.
- **🛡️ 4-Layer Multi-Boot Corruption Defense:** Permanently blocks macOS from dropping `.DS_Store`, `._*` AppleDouble files, `.Spotlight-V100`, `.fseventsd`, and `.Trashes` on foreign partitions. Enforces `windows_names` on NTFS.
- **🛑 Safe Shutdown & Reboot Guard:** Traps system shutdown signals (`SIGTERM` / `SIGINT` / `SIGHUP`) to run `dot_clean -m`, flush dirty kernel buffers (`/bin/sync`), export ZFS pools, cleanly terminate FUSE processes, and ensure zero dirty journals before reboot.
- **🪟 Native Mach-O Cocoa Control Center + CLI:** Compiled Objective-C Cocoa/WebKit wrapper (`app/native/main.m`) so macOS Menu Bar displays **UniMount** (never `osascript`), paired with a full CLI and local HTTP JSON API (`127.0.0.1:19845`).

---

## 🏗️ Multi-Engine Architecture

UniMount selects the optimal driver engine based on partition filesystem signatures and GPT Partition Type GUIDs:

```mermaid
flowchart TD
    Disk[Storage Device / Partition Event] --> Probe[Raw Superblock Magic & GPT Inspector]
    Probe --> Decision{Filesystem Detection}
    
    Decision -->|NTFS| FUSE_NTFS[Direct FUSE: ntfs-3g + ntfs-3g.probe + windows_names]
    Decision -->|EXT2 / EXT3 / EXT4| FUSE_EXT[Direct FUSE: fuse2fs + e2fsck]
    Decision -->|UFS / UFS2| FUSE_UFS[Direct FUSE: Native macOS fuse-ufs + fuse-ufs.probe]
    Decision -->|ZFS Pools| ZFS_ENG[OpenZFS Kernel Engine: zpool import]
    Decision -->|Btrfs / XFS / F2FS / BFS| HVF_ENG[Micro-Linux HVF Bridge: Hypervisor.framework]
    Decision -->|FAT32 / exFAT / APFS / HFS+| NATIVE[macOS DiskArbitration Engine]
    
    FUSE_NTFS --> Hygiene[4-Layer Anti-Junk Immunization]
    FUSE_EXT --> Hygiene
    FUSE_UFS --> Hygiene
    ZFS_ENG --> Hygiene
    HVF_ENG --> Hygiene
    NATIVE --> Hygiene
    
    Hygiene --> Ready[/Volumes/MountPoint Ready & Protected]
```

### Native FreeBSD UFS2 Port (`vendor/fuse-ufs2-src`)
macOS dropped native UFS support years ago, and upstream `fuse-ufs` did not compile or register volumes properly on modern macOS (`Darwin` / Clang). UniMount includes a custom-patched port of `fuse-ufs` and `fuse-ufs.probe`:
- **Darwin Header & Type Compatibility:** Resolved Clang/macOS SDK collisions (`sys/vfs.h`, `struct statfs`, `stdint.h` types `__u64`, `__u32`, `blk_t`, and `DIRENT_*`).
- **Darwin VFS Registration:** Enabled `allow_other,local,noappledouble,use_ino`, `fstypename=ufs`, and `volname=` under `__APPLE__`, with duplicate option guards and trailing-comma sanitization.
- **VFS Device ID Integrity:** Guarded `st->st_dev` pointer casting under `#if !defined(__APPLE__)` in `do_fillstatbuf.c` so macFUSE assigns valid kernel VFS device IDs, enabling full Finder Desktop and Sidebar visibility alongside live Read-Write access.

---

## 🛡️ The 4-Layer Multi-Boot Protection Guard

When macOS mounts foreign drives, background daemons (`mds`, `fseventsd`, `Finder`) normally inject Apple-specific metadata that can trigger Windows `chkdsk` loops or Linux/FreeBSD `fsck` repair prompts. UniMount eliminates this risk across 4 layers:

```mermaid
sequenceDiagram
    autonumber
    actor System as macOS Boot / User Action
    participant Daemon as unimountd Daemon
    participant Engine as Driver Engine (ntfs-3g / fuse2fs / fuse-ufs)
    participant Disk as Target Partition (NTFS / EXT4 / UFS2)

    System->>Daemon: Mount Request (GPT UUID)
    Daemon->>Engine: Spawn with local, allow_other, noappledouble / auto_xattr
    Engine->>Disk: Attach filesystem
    Daemon->>Disk: Create .metadata_never_index
    Daemon->>System: Execute mdutil -i off & mdutil -d
    Daemon->>Disk: Create .fseventsd/no_log
    Daemon->>Disk: Plant dummy .Trashes & .TemporaryItems (chmod 000)
    Note over Disk: Volume is fully immunized from Apple junk

    alt Unmount or Shutdown Triggered
        System->>Daemon: SIGTERM or User Unmount
        Daemon->>Disk: Run dot_clean -m (strip AppleDouble)
        Daemon->>Disk: Sweep stray .DS_Store
        Daemon->>Disk: Execute /bin/sync (flush kernel caches)
        Daemon->>Engine: Unmount cleanly & verify process termination
        Note over Disk: Journal is 100% clean for Windows / Linux / FreeBSD reboot
    end
```

### Detailed Protection Breakdown

1. **Global Configuration:** Disables desktop service metadata writes on removable and network stores (`DSDontWriteNetworkStores` and `DSDontWriteUSBStores`).
2. **Driver Mount Options:** Uses `auto_xattr` / `noappledouble` to inhibit `._*` sidecar generation, `defer_permissions` / `negative_vncache`, and `windows_names` on NTFS.
3. **Volume-Level Immunization:**
   - `.metadata_never_index` + `mdutil -i off` / `mdutil -d`: Forces Spotlight indexers (`mds`, `mdworker`) to disengage.
   - `.fseventsd/no_log`: Halts filesystem transaction logging.
   - Read-only `.Trashes` dummy file (`chmod 000`) + `.TemporaryItems`: Prevents Finder from creating trash directories on foreign drives.
4. **Pre-Unmount Sanitization:** Executes native `/usr/bin/dot_clean -m`, removes stray `.DS_Store` files, and runs `/bin/sync` before unmounting.

---

## 🚀 Getting Started

### 📦 Pre-built Releases (`dist/`)

Ready-to-use release artifacts can be built or downloaded from `dist/`:

| Package Format | Filename | Target Audience | Description |
| :--- | :--- | :--- | :--- |
| **Disk Image (DMG)** | `UniMount-1.0.0.dmg` | Standard macOS Users | Drag-and-drop `UniMount.app` bundle with embedded offline drivers and `/Applications` symlink. |
| **macOS Installer (PKG)** | `UniMount-1.0.0.pkg` | Beginners & Automated Setup | Standard Apple installer package installing to `/Applications` with post-install root driver linking and `LaunchDaemon` setup. |

---

### Building from Source & Developer Setup

#### Prerequisites
- **macOS:** macOS Big Sur (11.0) / Monterey (12.x) or later (`x86_64` or `arm64`)
- **Xcode Command Line Tools:** `clang`, `make` (for compiling the Cocoa launcher and `fuse-ufs`)
- **FUSE Runtime:** [macFUSE](https://osxfuse.github.io/) 4.x or 5.x (5.5.0 DMG is bundled in `vendor/macfuse.dmg`)

#### Step-by-Step Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/mosyans/UniMount.git
   cd UniMount
   ```

2. **Install bundled drivers (`macFUSE`, `ntfs-3g`, `e2fsprogs`, `fuse2fs`, `fuse-ufs`) & activate Root LaunchDaemon:**
   ```bash
   sudo ./scripts/install-all-root.sh
   ```

3. **(Optional) Recompile `fuse2fs` or `fuse-ufs` from source:**
   ```bash
   sudo ./scripts/compile-fuse2fs.sh
   # Or rebuild native fuse-ufs:
   make -C vendor/fuse-ufs2-src/fuse-ufs
   ```

4. **Build the macOS App & Distribution Packages:**
   ```bash
   # Build UniMount.app (also installs/updates /Applications/UniMount.app if writable)
   ./scripts/build-app.sh

   # Build macOS Installer (.pkg) and Disk Image (.dmg) in dist/
   ./scripts/build-pkg.sh
   ./scripts/build-dmg.sh
   ```

5. **Uninstall (if needed):**
   ```bash
   sudo ./scripts/uninstall.sh
   ```

---

## 💻 Command-Line & HTTP API Usage

### CLI (`daemon/unimountd.rb`)
The core daemon can be operated directly from the terminal:

```bash
# Display system partition status and engine health
sudo ./daemon/unimountd.rb status

# Mount a specific partition in Read-Write mode
sudo ./daemon/unimountd.rb mount disk0s9 rw

# Mount a partition in Read-Only mode
sudo ./daemon/unimountd.rb mount disk0s4 ro

# Unmount a single partition safely
sudo ./daemon/unimountd.rb unmount disk0s9

# Check filesystem health (ntfs-3g.probe / e2fsck)
sudo ./daemon/unimountd.rb health disk0s4

# Check open file handles blocking unmount
sudo ./daemon/unimountd.rb lsof disk0s9

# Mount all enabled partitions defined in config.json
sudo ./daemon/unimountd.rb mount-all

# Safe unmount all partitions and flush buffers (Shutdown procedure)
sudo ./daemon/unimountd.rb unmount-all --shutdown

# Run as background LaunchDaemon HTTP API service
sudo ./daemon/unimountd.rb --daemon
```

### Local HTTP JSON API (`http://127.0.0.1:19845/api`)
When `unimountd` is running in daemon mode, the UI and local tools interact via `POST /api`:

```bash
# Query live partition & engine status
curl -s -X POST http://127.0.0.1:19845/api -d '{"action":"status"}'

# Mount a partition Read-Write
curl -s -X POST http://127.0.0.1:19845/api -d '{"action":"mount","id":"disk0s9","mode":"rw"}'

# Unmount a partition safely
curl -s -X POST http://127.0.0.1:19845/api -d '{"action":"unmount","id":"disk0s9"}'

# Trigger root driver installation & LaunchDaemon reload
curl -s -X POST http://127.0.0.1:19845/api -d '{"action":"install_system"}'
```

Supported API actions: `status`, `mount`, `unmount`, `mount_all`, `unmount_all`, `health`, `lsof`, `save_rule`, `save_global`, `logs`, `open_finder`, `install_system`, `compile_fuse2fs`, `install_openzfs`.

---

## ⚙️ Configuration File (`config.json`)

UniMount configuration is stored in [`config/default-config.json`](config/default-config.json) (and `/Library/Application Support/UniMount/config.json` when installed system-wide):

```json
{
  "app_name": "UniMount by Mosyans",
  "version": "1.0.0",
  "global_settings": {
    "auto_mount_on_boot": true,
    "safe_unmount_on_shutdown": true,
    "unmount_on_sleep": false,
    "default_naming_mode": "auto_gparted",
    "default_mount_mode": "rw",
    "safe_ro_fallback_on_dirty": true,
    "anti_macos_junk": true,
    "disable_spotlight_indexing": true
  },
  "partition_rules": {
    "35D2C070-D75E-11F1-B1AB-201A06362754": {
      "gpt_uuid": "35D2C070-D75E-11F1-B1AB-201A06362754",
      "filesystem": "ntfs",
      "enabled": true,
      "auto_mount_boot": true,
      "mount_mode": "rw",
      "naming_mode": "auto_gparted",
      "anti_macos_junk": true,
      "disable_spotlight": true,
      "notes": "Windows 11 System Partition"
    }
  }
}
```

---

## 🤝 Project Structure

```text
UniMount/
├── app/
│   ├── native/main.m           # Native Mach-O Cocoa + WKWebView launcher
│   └── ui/                     # WebKit GUI Control Center (HTML/CSS/JS + live_state.js)
├── config/                     # Default partition & global configurations
├── daemon/
│   ├── unimountd.rb            # Core Ruby daemon, CLI & HTTP API server
│   └── com.mosyans.unimountd.plist # macOS LaunchDaemon definition
├── dist/                       # Built UniMount.app, .pkg, and .dmg artifacts
├── scripts/                    # Build, PKG/DMG packaging, install & compile scripts
└── vendor/
    ├── bin/                    # Custom compiled fuse-ufs & fuse-ufs.probe binaries
    ├── fuse-ufs2-src/          # Patched macOS port of fuse-ufs & FreeBSD libufs
    ├── macfuse.dmg             # Bundled macFUSE 5.5.0 installer
    ├── ntfs-3g-mac/            # Bundled ntfs-3g 2022.10.3 & ntfsprogs
    └── e2fsprogs/              # Bundled e2fsprogs 1.47.0 & fuse2fs
```

---

## 🎗️ Credits & Upstream Engines

UniMount is built upon the foundational work of the open-source filesystem and virtualization community. We gratefully acknowledge and credit the following upstream projects, drivers, and libraries:

| Project / Library | Role in UniMount | Upstream Maintainers | License |
| :--- | :--- | :--- | :--- |
| **[macFUSE](https://osxfuse.github.io/)** | VFS Kernel Extension & Userspace Bridge | Benjamin Fleischer & osxfuse Contributors | BSD-like / LGPL |
| **[ntfs-3g](https://github.com/tuxera/ntfs-3g)** | Third-Generation Read-Write NTFS Driver & `ntfsprogs` | Tuxera, Jean-Pierre André, Erik Larsson | GPLv2 / LGPLv2 |
| **[e2fsprogs & fuse2fs](https://github.com/tytso/e2fsprogs)** | EXT2/3/4 Tools, Superblock Inspector & FUSE Driver | Theodore Ts'o & Ext4 Community | GPLv2 / LGPLv2 |
| **[fuse-ufs](https://sourceforge.net/projects/fuse-ufs/)** & **FreeBSD `libufs`** | Read-Write UFS/UFS2 FUSE Driver (Ported for macOS) | Manish Katiyar, Jan Blumschein & FreeBSD Project | GPLv2 / BSD |
| **[OpenZFS on OS X](https://openzfsonosx.org/)** | Native ZFS Pool Kernel Engine (`zpool` / `zfs`) | Jörgen Lundman & OpenZFS Community | CDDL 1.0 |
| **[QEMU](https://www.qemu.org/)** | Micro-Linux HVF Bridge Virtualization Engine | Fabrice Bellard & QEMU Contributors | GPLv2 |
| **Apple WebKit & Cocoa** | Native Control Center GUI & Mach-O Launcher | Apple Inc. | Apple / BSD |

All third-party trademarks, driver binaries, and project names remain the property of their respective owners.

---

## 📄 License

This project is licensed under the terms of the MIT License. See [LICENSE](LICENSE) for details.
