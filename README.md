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

**UniMount** is an automated, multi-engine partition mounting system and privileged daemon (`unimountd`) built for macOS (macOS 11 Big Sur through macOS 15+). It enables verified, high-performance read-write access to foreign filesystems (**NTFS, EXT4, EXT3, EXT2, exFAT**) with optional support for **OpenZFS storage pools**, while strictly enforcing a **4-Layer Anti-Junk & Filesystem Protection Guard** to prevent macOS from corrupting multi-boot environments (such as Windows 11 and Linux).

---

## 🌟 Core Highlights

- **🔒 Boot-Time Auto-Mount via GPT UUID:** Mounts internal and external partitions at system startup via root `LaunchDaemon`. Partitions are tracked by GPT UUID rather than `/dev/diskXsY`, remaining immune to device renumbering across boots.
- **🏷️ Smart Label Sync (GParted Integration):** Automatically syncs volume mount points in `/Volumes/` with filesystem labels and partition names set in tools like GParted, with graceful fallbacks (`NTFS_disk0s3`, `EXT4_disk0s5`).
- **🛡️ 4-Layer Multi-Boot Corruption Defense:** Permanently blocks macOS from dropping `.DS_Store`, `._*` AppleDouble files, `.Spotlight-V100`, `.fseventsd`, and `.Trashes` on foreign partitions. Enforces `windows_names` on NTFS to prevent NTFS MFT errors.
- **🛑 Safe Shutdown & Reboot Guard:** Traps system shutdown signals (`SIGTERM` / `NSWorkspace.willPowerOffNotification`) with a 45-second grace period to flush dirty kernel buffers (`/bin/sync`), export ZFS pools, cleanly terminate FUSE drivers, and ensure zero dirty journals before the computer reboots.
- **🖥️ Dual Interface (UI & CLI):** Includes a native WebKit-powered Control Center and a standalone command-line interface.

---

## 🏗️ Multi-Engine Architecture

UniMount selects the optimal driver engine based on partition filesystem signatures:

```mermaid
flowchart TD
    Disk[Storage Device / Partition Event] --> Probe[Raw Superblock Magic & GPT Inspector]
    Probe --> Decision{Filesystem Detection}
    
    Decision -->|NTFS| FUSE_NTFS[Direct FUSE: ntfs-3g + windows_names]
    Decision -->|EXT2 / EXT3 / EXT4| FUSE_EXT[Direct FUSE: fuse2fs / ext4fuse]
    Decision -->|ZFS Pools| ZFS_ENG[OpenZFS Kernel Engine: zpool import]
    Decision -->|Btrfs / XFS / F2FS / BFS| HVF_ENG[Micro-Linux HVF Bridge: Hypervisor.framework]
    Decision -->|FAT32 / exFAT / APFS / HFS+| NATIVE[macOS DiskArbitration Engine]
    
    FUSE_NTFS --> Hygiene[4-Layer Anti-Junk Immunization]
    FUSE_EXT --> Hygiene
    ZFS_ENG --> Hygiene
    HVF_ENG --> Hygiene
    NATIVE --> Hygiene
    
    Hygiene --> Ready[/Volumes/MountPoint Ready & Protected]
```

---

## 🛡️ The Multi-Boot Protection Guard

When macOS mounts foreign drives, background daemons normally inject Apple-specific metadata that can trigger Windows `chkdsk` loops or Linux `e2fsck` emergency repair modes. UniMount eliminates this risk across 4 distinct layers:

```mermaid
sequenceDiagram
    autonumber
    actor System as macOS Boot / User Action
    participant Daemon as unimountd Daemon
    participant Engine as Driver Engine (ntfs-3g / fuse2fs)
    participant Disk as Target Partition (NTFS / EXT4)

    System->>Daemon: Mount Request (GPT UUID)
    Daemon->>Engine: Spawn with noappledouble & windows_names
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
        Note over Disk: Journal is 100% clean for Windows / Linux reboot
    end
```

### Detailed Protection Breakdown

1. **Global Configuration:** Disables desktop service metadata writes on removable and external stores (`DSDontWriteNetworkStores` and `DSDontWriteUSBStores`).
2. **Driver Mount Options:** Injects `noappledouble` to inhibit `._*` sidecar file generation, and `windows_names` to prevent illegal Windows filename characters.
3. **Volume-Level Immunization:**
   - `.metadata_never_index` + `mdutil -i off`: Forces Spotlight indexers (`mds`, `mdworker`) to disengage.
   - `.fseventsd/no_log`: Halts filesystem transaction logging.
   - Read-only `.Trashes` dummy file (`chmod 000`): Prevents Finder from creating a trash directory, prompting an immediate permanent delete dialog instead.
   - Dummy `.TemporaryItems` lock file.
4. **Pre-Unmount Sanitization:** Executes native `/usr/bin/dot_clean -m` and `/bin/sync` before unmounting to ensure pristine journals for alternative operating systems.

---

## 🚀 Getting Started

### 📦 Downloads (Pre-built Releases)

Download the latest ready-to-use release from GitHub Releases:

| Package Format | Filename | Target Audience | Description |
| :--- | :--- | :--- | :--- |
| **Disk Image (DMG)** | `UniMount-1.0.0.dmg` | Standard macOS Users | Drag-and-drop bundle with embedded offline drivers and in-app driver setup wizard. |
| **macOS Installer (PKG)** | `UniMount-1.0.0.pkg` | Beginners & Automated Setup | Standard Apple installer with automatic root driver linking and LaunchDaemon registration. |

---

### Building from Source & Developer Setup

- **macOS:** macOS Monterey (12.x) or later (`x86_64` or `arm64`)
- **FUSE Runtime:** [macFUSE](https://osxfuse.github.io/) 4.x or 5.x installed
- **Filesystem Utilities:** `ntfs-3g` (for NTFS write support), `e2fsprogs` / `fuse2fs` (for EXT4 write support)

### Quick Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/mosyans/UniMount.git
   cd UniMount
   ```

2. **Run the bundled driver installer:**
   ```bash
   sudo ./scripts/install-all-root.sh
   ```

3. **Compile or link fuse2fs (for EXT4 read-write):**
   ```bash
   sudo ./scripts/compile-fuse2fs.sh
   ```

4. **Build the Desktop Control Center:**
   ```bash
   ./scripts/build-app.sh
   ```

---

## 💻 Command-Line Usage

The core daemon (`unimountd.rb`) can be operated directly from the terminal:

```bash
# Display system partition status and engine health
sudo ./daemon/unimountd.rb status

# Mount a specific partition in Read-Write mode
sudo ./daemon/unimountd.rb mount disk0s4 rw

# Mount a partition in Read-Only mode
sudo ./daemon/unimountd.rb mount disk0s4 ro

# Unmount a single partition safely
sudo ./daemon/unimountd.rb unmount disk0s4

# Mount all enabled partitions defined in config.json
sudo ./daemon/unimountd.rb mount-all

# Safe unmount all partitions and flush buffers (Shutdown procedure)
sudo ./daemon/unimountd.rb unmount-all --shutdown

# Run as background LaunchDaemon service
sudo ./daemon/unimountd.rb --daemon
```

---

## ⚙️ Configuration File (`config.json`)

UniMount configuration is stored in `config/default-config.json` (and `/Library/Application Support/UniMount/config.json` when installed system-wide):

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

```
UniMount/
├── app/                  # WebKit GUI Control Center (HTML/CSS/JS)
├── config/               # Default partition configurations
├── daemon/               # Core unimountd Ruby daemon & launchd plist
├── dist/                 # Compiled UniMount.app bundle
├── scripts/              # Build, installation, and compilation scripts
└── vendor/               # Bundled driver binaries and headers
```

---

## 🎗️ Credits & Upstream Engines

UniMount is built upon the foundational work of the open-source filesystem and virtualization community. We gratefully acknowledge and credit the following upstream projects, drivers, and libraries:

| Project / Library | Role in UniMount | Upstream Maintainers | License |
| :--- | :--- | :--- | :--- |
| **[macFUSE](https://osxfuse.github.io/)** | VFS Kernel Extension & Userspace Bridge | Benjamin Fleischer & osxfuse Contributors | BSD-like / LGPL |
| **[ntfs-3g](https://github.com/tuxera/ntfs-3g)** | Third-Generation Read-Write NTFS Driver & `ntfsprogs` | Tuxera, Jean-Pierre André, Erik Larsson | GPLv2 / LGPLv2 |
| **[e2fsprogs & fuse2fs](https://github.com/tytso/e2fsprogs)** | EXT2/3/4 Tools, Superblock Inspector & FUSE Driver | Theodore Ts'o & Ext4 Community | GPLv2 / LGPLv2 |
| **[OpenZFS on OS X](https://openzfsonosx.org/)** | Native ZFS Pool Kernel Engine (`zpool` / `zfs`) | Jörgen Lundman & OpenZFS Community | CDDL 1.0 |
| **[QEMU](https://www.qemu.org/)** | Micro-Linux HVF Bridge Virtualization Engine | Fabrice Bellard & QEMU Contributors | GPLv2 |
| **Apple WebKit & Cocoa / JXA** | Native Control Center GUI & Runtime Bridge | Apple Inc. | Apple / BSD |

All third-party trademarks, driver binaries, and project names remain the property of their respective owners.

---

## 📄 License

This project is licensed under the terms of the MIT License. See [LICENSE](LICENSE) for details.
