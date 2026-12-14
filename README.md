<div align="center">
  <img src="app/ui/logo.png" alt="UniMount Logo" width="118" />
  <h1>UniMount v2.0.0</h1>
  <p><strong>Universal Cross-OS Partition Mounter · Kernel 0-Bit Write-Blocker · FreeBSD UFS2 CRC32C Safe-RW Engine · Unified Crypto Unlocker · Copy-on-Write Disk Images · Multi-Boot Protection Suite for macOS, Windows, Linux &amp; BSD Family</strong></p>
  <p>
    <a href="https://github.com/mosyan/UniMount/releases/tag/v2.0.0"><img src="https://img.shields.io/badge/Release-v2.0.0-0ea5e9?style=for-the-badge&logo=github" alt="Release v2.0.0" /></a>
    <a href="#macos-native-rust-v20-universal2"><img src="https://img.shields.io/badge/macOS-Big%20Sur%2011%20%E2%86%92%2027-111827?style=for-the-badge&logo=apple&logoColor=white" alt="macOS 11 to 27" /></a>
    <a href="#windows-native-rust--classic-xp11"><img src="https://img.shields.io/badge/Windows-XP%20SP3%20%E2%86%92%2011-0078D4?style=for-the-badge&logo=windows&logoColor=white" alt="Windows XP to 11" /></a>
    <a href="#linux-native-2-tier-rust--universal-musl"><img src="https://img.shields.io/badge/Linux-Kernel%203.10%20%E2%86%92%207.x-FCC624?style=for-the-badge&logo=linux&logoColor=black" alt="Linux Kernel 3.10 to 7.x" /></a>
    <a href="#bsd-family-edition--kernel-grade-freebsd-expansion"><img src="https://img.shields.io/badge/BSD%20Family-FreeBSD%20%C2%B7%20NetBSD%20%C2%B7%20OpenBSD%20%C2%B7%20DragonFly-AB2B28?style=for-the-badge&logo=freebsd&logoColor=white" alt="BSD Family" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge" alt="MIT License" /></a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Filesystems-NTFS%20%7C%20EXT4%20%7C%20UFS2%20%7C%20ZFS%20%7C%20Btrfs%20%7C%20XFS%20%7C%20APFS%20%7C%20HFS%2B-3b82f6" alt="Filesystems" />
    <img src="https://img.shields.io/badge/Crypto-BitLocker%20%7C%20LUKS2%20%7C%20VeraCrypt%20%7C%20GELI%20%7C%20FileVault-10b981" alt="Crypto" />
    <img src="https://img.shields.io/badge/UFS2%20Parity-4--Way%20CRC32C%20Verified-ef4444" alt="UFS2 4-Way Parity" />
    <img src="https://img.shields.io/badge/Sandbox-FreeBSD%20Capsicum%20cap__enter(2)-6366f1" alt="Capsicum Sandbox" />
    <img src="https://img.shields.io/badge/CLI-Unix%20Pro%20(%2D%2Djson%20%2B%204--Tab%20TUI)-f59e0b" alt="CLI and TUI" />
  </p>
  <p>
    <a href="#background--why-unimount-exists">Background</a> ·
    <a href="#screenshots">Screenshots</a> ·
    <a href="#4-platform-native-architecture">Architecture</a> ·
    <a href="#bsd-family-edition--kernel-grade-freebsd-expansion">BSD Family</a> ·
    <a href="#freebsd-1215-ufs2-dual-tier-safe-rw--multi-boot-hardening">UFS2 Safety</a> ·
    <a href="#complete-feature-matrix">Features</a> ·
    <a href="#installation--setup">Installation</a> ·
    <a href="#official-cli-unimount--field-reference">CLI Reference</a> ·
    <a href="#project-architecture--build-from-source">Build from Source</a>
  </p>
  <p>
    Created &amp; Engineered by <strong>Mochamad Syaiful Anwar</strong> (<a href="https://mosyans.web.id">mosyans.web.id</a>) ·
    Repository: <a href="https://github.com/mosyan/UniMount"><strong>github.com/mosyan/UniMount</strong></a>
  </p>
</div>

---

## Background & Why UniMount Exists

> *"Built out of real-world multi-OS tinkering — because one machine shouldn't need paid drivers or risky hacks just to read and write across operating systems safely."*

**UniMount** was born from the daily workflow of **Mochamad Syaiful Anwar** — a hands-on systems engineer and multi-boot enthusiast who regularly runs **macOS, Linux (Arch/Kali/Ubuntu/ChromeOS), Windows 11, FreeBSD 15, and Haiku** on the same physical machine, working heavily across both **GUI desktops** and **CLI terminal environments**.

Working across multi-boot partitions and virtual disk images has always been a minefield:
- **macOS** mounts **NTFS** read-only, has no native R/W for **EXT2/3/4**, **FreeBSD UFS2**, **Btrfs**, **XFS**, or **OpenZFS**, and silently pollutes foreign OS drives with `.DS_Store`, `.Spotlight-V100`, `.Trashes`, and `._*` AppleDouble clutter.
- **FreeBSD & BSD desktops** lack a modern unified GUI + `--json` CLI storage control center, hit raw-GEOM `EINVAL` errors on Apple APFS (`libfsapfs`), and hit `Permission denied` on Linux `/home/<user>` directories due to UID `1000` vs FreeBSD UID `1001` mismatches.
- **Legacy `fuse-ufs` (2013)** silently corrupts modern **FreeBSD 12–15 UFS2** volumes on the very first write (missing Castagnoli CRC32C check-hashes, ignoring `FS_SUJ`, `cg_initediblk` off-by-one resurrection of stale inodes, 32 KB heap over-read in `ufs_block_free`, and `ufs_truncate` data loss).
- **Windows Fast Startup** and **Linux `swsusp` hibernation** leave live hibernation state on disk that can be destroyed by careless cross-OS writes.
- Mounting `.qcow2`, `.vmdk`, ChromeOS multi-partition `.img`, or **BitLocker / LUKS2 / VeraCrypt / GELI** encrypted volumes usually requires juggling half a dozen brittle terminal commands.

**UniMount** unifies all of this into a single, safety-first, open-source **Native GUI + 4-Tab TUI + `--json` CLI + Privileged Daemon** platform across **macOS, Windows, Linux, and the BSD Family** — engineered for power users, sysadmins, DevOps engineers, homelab operators, and digital forensics analysts.

---

## Screenshots

| Control Center — Disks &amp; Partitions | Images, Archives &amp; CoW Overlay |
| :---: | :---: |
| <img src="docs/screenshots/SS1-Unimount.png" alt="Disks and Partitions" width="430" /> | <img src="docs/screenshots/SS2-Unimount.png" alt="Images and Archives" width="430" /> |
| **Per-UUID Rules &amp; Custom Icons** | **Multi-Engine &amp; Drivers Status** |
| <img src="docs/screenshots/SS3-UniMount.png" alt="Auto-Mount and Naming" width="430" /> | <img src="docs/screenshots/SS4-UniMount.png" alt="Engines and Drivers" width="430" /> |
| **Safety Guard &amp; Real-Time Audit Logs** | **About UniMount** |
| <img src="docs/screenshots/SS5-UniMount.png" alt="Safety Guard and Logs" width="430" /> | <img src="docs/screenshots/SS6-UniMount.png" alt="About UniMount" width="430" /> |

<details>
<summary><strong>Live File Manager Integration Proofs (FreeBSD UFS2, Kali Linux EXT4, Windows 11 NTFS)</strong></summary>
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

## 4-Platform Native Architecture

```mermaid
flowchart TB
    subgraph UI["User Interfaces (Shared Control Center + Native Clients)"]
        GUI["Native Desktop GUI<br/>(Tauri v2 · GTK3/WebKit2GTK 4.1 · Win32 Classic)"]
        TUI["4-Tab Keyboard TUI<br/>(ratatui · unimount tui)"]
        CLI["Unix Pro CLI (--json)<br/>(unimount · shell completions)"]
        WEB["Embedded Web UI<br/>(127.0.0.1:19845/ui/ · ticket auth)"]
    end

    subgraph IPC["Authenticated Local Control Plane"]
        API["Privileged Root/SYSTEM Daemon (unimountd)<br/>getpeereid / SO_PEERCRED UDS · Constant-Time Token · Origin Guard"]
    end

    subgraph CORE["4-Way Parity Core Engines (100% Identical ufs2.rs CRC32C Gate)"]
        MAC["macOS Rust v2.0<br/>DiskArbitration · Virtualization.framework · Keychain · libproc"]
        WIN["Windows Native + Classic<br/>Win32 IOCTL · WinFsp · WHPX · PRESHUTDOWN Service"]
        LIN["Linux 2-Tier (Tauri + Static musl)<br/>BLKROSET · overlayfs CoW · idmap · LVM2 · Btrfs · ZFS"]
        BSD["BSD Family (3-Tier + Kernel-Grade)<br/>kern.geom.confxml · gnop · Capsicum · devd · bindfs · bectl"]
    end

    GUI & TUI & CLI & WEB --> API
    API --> MAC & WIN & LIN & BSD
```

### Cross-OS Platform Matrix

| Platform | Editions &amp; Tiers | Supported OS Range | Privileged Service | Native GUI / TUI / Web | Packaging Formats |
| :--- | :--- | :--- | :--- | :--- | :--- |
| <img src="docs/icons/macos.svg" width="16" height="16" align="absmiddle" alt="macOS" /> **macOS** | Native Rust Universal2 (`arm64` + `x86_64`) + Legacy Ruby v1.0 | Big Sur 11 → macOS 27 | Root `LaunchDaemon` | Tauri v2 + 4-Tab TUI + Web UI | `.dmg`, `.pkg`, Homebrew Cask/Formula, CLI `.tar.gz` |
| <img src="docs/icons/windows.svg" width="16" height="16" align="absmiddle" alt="Windows" /> **Windows** | Modern Rust (`x64`/`x86`) + Classic Win32 C++ (`x64`/`x86`, zero `.NET`/WebView2) | Windows XP SP3 → Windows 11 | `SYSTEM` Service (`PRESHUTDOWN`) | Tauri v2 / Native Win32 + CLI | WiX Enterprise `.msi`, Setup `.exe`, Portable `.zip` |
| <img src="docs/icons/linux.svg" width="16" height="16" align="absmiddle" alt="Linux" /> **Linux** | Tier 1 Desktop (`x86_64`) + Tier 2 Zero-GLIBC Static `musl` (`x86_64`, `aarch64`, `i686`, `armv7`) | Kernel 3.10 → 7.x (systemd, OpenRC, runit, SysVinit) | Init-agnostic `unimountd` | Tauri v2 + 4-Tab TUI + Web UI | `.deb`, `.rpm`, `.AppImage`, `.flatpak`, `.pkg.tar.zst`, `.xbps`, `.apk`, `.run`, `.tar.xz` |
| <img src="docs/icons/bsd.svg" width="16" height="16" align="absmiddle" alt="BSD" /> **BSD Family** | Tier 1 Native Desktop + Tier 2 Multi-BSD Rust Core + Tier 3 Pure C++11 (`bsd-legacy`) | FreeBSD 12 → 15.x, GhostBSD, NomadBSD, NetBSD, OpenBSD, DragonFly BSD | `rc.d` (`KEYWORD: shutdown`) / `rcctl` + `devd` | GTK3/WebKit2GTK 4.1 (`unimount-gui`) + 4-Tab TUI + Web UI | FreeBSD `.pkg`, Ports Tree (`USES=cargo`, `@cli`/`@gui`), `.tar.xz`, POSIX `install-unimount-bsd.sh` |

---

## <img src="docs/icons/bsd.svg" width="20" height="20" align="absmiddle" alt="BSD" /> BSD Family Edition &amp; Kernel-Grade FreeBSD Expansion

UniMount provides first-class native storage management across **FreeBSD, NetBSD, OpenBSD, and DragonFly BSD** — combining a 3-Tier Rust + Pure C++11 architecture with deep FreeBSD kernel-level subsystems:

### 3-Tier BSD Architecture
1. **Tier 1 — Native FreeBSD Desktop &amp; Workstation (`bsd/`)**:
   - Native desktop window (`unimount-bsd-webview.c` via **GTK3 + WebKit2GTK 4.1**) matching the macOS/Windows/Linux Control Center 1:1, plus a zero-WebKit pure-GTK3 fallback (`unimount-bsd-gtk.c`).
   - Real GPT partition names &amp; labels via `gpart list` + `/usr/sbin/fstyp -l` (`MACINTOSH`, `WINDOWS 11`, `HAIKU OS`, `KALI LINUX`, `FREEBSD`).
   - Automatic `~/.config/gtk-3.0/bookmarks` Places sync, custom UniMount RW/RO SVG/PNG disk icons, and **Thunar 4.20 native `metadata::emblems`** (`emblem-unimount-rw` emerald / `emblem-unimount-ro` amber) + folder highlight colors.
2. **Tier 2 — Headless / SSH Multi-BSD Rust Core**:
   - Privileged `unimountd` daemon with `getpeereid` Unix Domain Socket authentication, persistent `/var/run/unimount/web.session` across restarts, 4-tab `ratatui` TUI (`unimount tui`), and embedded Web Control Center (`unimount web`).
   - Multi-BSD block discovery: FreeBSD GEOM/`gpart`/`fstyp`, NetBSD `dkctl` wedges, OpenBSD `disklabel`/DUID, and DragonFly BSD HAMMER/HAMMER2.
3. **Tier 3 — Ultra-Legacy Pure C++11 (`bsd-legacy/`)**:
   - Standalone `unimount-legacy` POSIX CLI compiled with standard `c++` (`clang++`/`g++` C++11) — zero Rust toolchain, zero GTK, zero WebKit — for EOL and non-Rust BSD platforms.

### Kernel-Grade FreeBSD Capabilities (Phase 6)
- **Atomic `kern.geom.confxml` Topology Parser (`geom_kernel.rs`)**: Zero text-scraping — reads the live kernel GEOM XML tree atomically via `sysctl -n kern.geom.confxml` (`unimount geom --json`).
- **Hardware-Level 0-Bit Write-Blocker &amp; Chaos Simulator (`gnop`)**: Wraps any raw block device into `/dev/<dev>.nop` via `gnop create -w 100` so **100% of writes are rejected at the GEOM block layer**, with optional 4Kn sector simulation (`-S 4096`) and latency/read-error chaos injection (`unimount gnop create/destroy`).
- **Partition Table Time-Machine (`gpart backup`)**: Atomically saves GPT/MBR partition table snapshots to `/var/db/unimount/gpart-backups/` before risky multi-boot operations (`unimount gpart-backup ada0`).
- **OpenZFS `altroot` Anti-Collision, `zpool checkpoint` &amp; `bectl` (`zfs_freebsd.rs`)**:
  - Imports foreign ZFS pools strictly under `zpool import -R /var/run/unimount/zfs/<pool> -N` so foreign `/` or `/usr` datasets can never collide with the host OS.
  - Supports 1-Click `zpool checkpoint` (`create` / `discard` / `rewind`), degraded rescue import (`-f -F -X -m -o readonly=on`), `zfs allow` non-root delegation, and `bectl list`/`mount` Boot Environment inspection (`unimount zfs datasets|bectl`).
- **Capsicum `cap_enter(2)` Sandboxed Magic-Bytes Parser (`capsicum.rs`)**: Forks an isolated worker process, opens the target image FD, irrevocably drops all ambient filesystem and network syscalls via `libc::cap_enter(2)`, and classifies untrusted `.qcow2`/`.vmdk`/`.e01`/`.tar.zst` headers strictly inside kernel capability mode (`unimount capsicum-inspect <file>`).
- **Real-Time Zero-Polling `devd` Socket Listener**: Connects directly to `/var/run/devd.seqpacket.pipe` (`SOCK_SEQPACKET`) for microsecond hotplug detection on `DEVFS`/`GEOM` events.
- **Automatic Non-Destructive Linux UID Mapper (`fusefs-bindfs`)**: Automatically detects FreeBSD desktop UID (`1001+`) vs Linux UID (`1000`) mismatches on EXT2/3/4 partitions, mounts kernel `ext2fs` to a private backing directory, and overlays bidirectional `bindfs --map=1000/<uid>:@1000/@<gid>` so Linux `/home/<user>` (`0700`) opens R/W seamlessly without ever altering on-disk Linux ownership — with **1-Click Install `fusefs-bindfs`** in the UI.
- **FreeBSD 1-Click `apfs-fuse` Source Builder**: Automatically clones and patches upstream `sgan81/apfs-fuse` for FreeBSD (`<sys/endian.h>`, `DIOCGMEDIASIZE`/`DIOCGSECTORSIZE`, FUSE3, and automatic sector-aligned `pread()` so raw `/dev/ada*` APFS partitions mount cleanly without `EINVAL`).
- **Base-System Telemetry, UEFI Multi-Boot, Jails &amp; Kernel `tarfs(5)` (`hardware_bsd.rs`)**:
  - Zero-`smartmontools` drive telemetry via `nvmecontrol logpage -p 2` and `camcontrol identify` + `camcontrol rescan all` (`unimount telemetry ada0`).
  - UEFI Multi-Boot inspector &amp; 1-Click Next-Boot (`efibootmgr -n -b XXXX`) directly from CLI (`unimount efi` / `unimount efi next 0004`).
  - FreeBSD Jails listing (`jls --libxo json`) &amp; 1-Click `mount_nullfs` into Jail roots (`unimount jails`).
  - Native FreeBSD 14+/15+ kernel `mount -t tarfs` zero-FUSE archive mounter (`unimount tarfs <archive> <mp>`).
  - Allowlisted `kldload` broker (`fusefs`, `geom_nop`, `geom_eli`, `geom_linux_lvm`, `geom_uzip`, `tarfs`, `nullfs`, `unionfs`, `ext2fs`, `ctl`).
- **Official FreeBSD Ports Tree Recipe (`bsd/freebsd-port/`)**: Ready-to-use `Makefile` (`USES=cargo`, `FLAVORS= gui cli` for headless servers vs desktop), `pkg-descr`, `pkg-plist`, and `files/unimountd.in`.

---

## FreeBSD 12–15 UFS2 Dual-Tier Safe-RW &amp; Multi-Boot Hardening

Modern FreeBSD (12.x–15.x) enables **Castagnoli CRC32C metadata check-hashes** (`FS_METACKHASH`: `CK_SUPERBLOCK`, `CK_CYLGRP`, `CK_INODE`) and **Soft Updates Journaling** (`FS_SUJ = 0x0008`) by default. UniMount protects FreeBSD partitions end-to-end with a **Dual-Tier Safe-RW Architecture** plus **6 Hardware/Metadata Safety Guards** verified by a **4-way byte-for-byte `ufs2.rs` parity gate** across Linux, macOS, Windows, and BSD:

### Dual-Tier UFS2 Safe-RW Engine Matrix

| Tier | Engine | Supported UFS2 Configurations | Host Platforms | Safety Guarantee |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0 (Always-Safe Fallback)** | Kernel `ufs` R/O or `fuse-ufs` R/O | **All UFS1 / UFS2** (including dirty, corrupted, or `FS_SUJ` without VM) | macOS, Linux, Windows | **0-byte disk writes** (`-EROFS` enforced at FUSE &amp; `bwrite` layers) |
| **Tier 1 (Fast Native FUSE R/W)** | **Hardened `fuse-ufs2-ng`** (`vendor/fuse-ufs2-src`) | Clean plain UFS2 &amp; clean Soft Updates (`-U`, **non-`FS_SUJ`**) with `CK_SUPERBLOCK\|CK_CYLGRP\|CK_INODE` | macOS (macFUSE/FUSE-T), Linux (FUSE) | **Verified 100% clean** in QEMU/KVM FreeBSD 15.1 (`fsck_ufs -p` &amp; `-n -f` **RC=0**, bit-exact SHA-256) |
| **Tier 2 (100% Native Kernel R/W)** | **`Micro-FreeBSD Bridge`** (`freebsd_bridge.rs`) | **All UFS2 including `FS_SUJ` (`SU+J`)**, ACLs, `chflags`, &amp; native `fsck_ufs` | Linux (KVM), macOS (HVF / AMD-safe TCG), Windows (WHPX) | **0% corruption risk** — genuine FreeBSD kernel mounts single-partition passthrough &amp; exports via loopback NFSv4 (`127.0.0.1`) |
| **Native BSD Host** | FreeBSD / NetBSD / OpenBSD Kernel `ufs`/`ffs` | **All UFS1 / UFS2 / FFS** natively at kernel VFS speed | FreeBSD, NetBSD, OpenBSD, DragonFly | Zero FUSE overhead + Castagnoli CRC32C pre-mount health verifier &amp; host-OS root guard |

#### What Was Fixed in Vendored `fuse-ufs2-ng` (`vendor/fuse-ufs2-src`)
- **FreeBSD 12–15 On-Disk ABI (`libufs/fs.h`, `libufs/dinode.h`)**: Added `fs_ckhash` (off `1304`), `fs_metackhash` (off `1308`), `cg_ckhash` (off `132`), `di_dirdepth` (off `240`), `di_ckhash` (off `244`), `FS_SUJ` (`0x0008`), `FS_METACKHASH` (`0x0200`), and `CK_*` flags — verified byte-exact (`sizeof(struct fs) == 1376`, `sizeof(struct ufs2_dinode) == 256`).
- **Bit-Exact Castagnoli CRC32C (`libufs/crc32c.c`)**: Recomputes `fs_ckhash`, `cg_ckhash`, and `di_ckhash` on every superblock, cylinder group, and inode write.
- **Clean Superblock Lifecycle &amp; Critical Upstream Data-Corruption Fixes**: Fixed `cg_initediblk` off-by-one ghost-inode resurrection, `ufs_block_free()` 32 KB heap over-read, `ufs_truncate()` multi-block data loss, `op_chown.c` swapped `uid`/`gid`, triple-indirect `di_ib[2]` writes for >2–4 GiB files, sparse block-0 reads, `op_rename.c` `di_dirdepth` updates, and strict `-EROFS` enforcement.
- **Capability Signature (`fuse-ufs2-ng:crc32c_sb_cg_ino`)**: Automatically distinguishes hardened `fuse-ufs2-ng` binaries from legacy `fuse-ufs` binaries at runtime.

### The 6 Multi-Boot Protection Guards
1. **Pre-Mount Capability Negotiator &amp; Strict Fail-Closed CRC32C Verifier (`ufs2.rs`)** — Verifies `fs_ckhash` and every cylinder group's `cg_ckhash` before R/W mount; downgrades dirty/corrupted/unsupported flags to Safe Read-Only.
2. **Anti-Hygiene-Write-Paradox &amp; Sibling OS-Root Protection Badge** — Identifies sibling OS roots (**FreeBSD**, **Linux**, **Windows**, **macOS**), blocks desktop clutter files (`.DS_Store`, `.metadata_never_index`, `.fseventsd`, `.nomedia`, `.directory`), and displays a **`Sibling <OS> OS`** badge.
3. **Post-Unmount Integrity Sentinel &amp; Crash-Recovery Guard (`CRASH_GUARD_UUIDS`)** — Re-verifies UFS2 superblock &amp; CG hashes right after `umount`; locks unhealthy UUIDs to R/O until repaired and re-verified.
4. **UFS2 Smart Disk Doctor &amp; Safe Dry-Run Analyzer** — Blocks blind `fsck_ufs -y` whenever `DUPS/BAD IN ROOT INODE` or `CANNOT ALLOCATE ROOT INODE` appears.
5. **Cross-OS Hibernation &amp; Fast Startup Guards** — Detects Windows Fast Startup dirty bits on NTFS and active Linux `swsusp` swap hibernation images, enforcing Safe Read-Only fallback.
6. **Automated CI/CD 4-Way UFS2 Regression Gate** — Verifies FreeBSD 15.1 C struct ABI, Rust unit tests across all 4 workspaces, and byte-for-byte `ufs2.rs` parity on every push.

---

## Complete Feature Matrix

### <img src="docs/icons/macos.svg" width="18" height="18" align="absmiddle" alt="macOS" /> macOS Native Rust v2.0 (Universal2)
- **5-Crate Native Rust Workspace &amp; Split-Entitlement Helpers**: `unimount-core` (26 modules), `unimount-daemon` (Root `LaunchDaemon` + UDS + Web UI), `unimount-cli` (+ 4-tab `ratatui` TUI), `unimount-app` (Tauri v2), `unimount-setup`, plus `unimount-da-guard` (DiskArbitration) &amp; `unimount-vm-helper` (Virtualization.framework).
- **Hybrid Kext-less &amp; Optional macFUSE Architecture**: Works with **FSKit (macOS 15.4+)**, **FUSE-T** (0% kexts, recommended for Apple Silicon M1–M4), Apple Loopback NFSv4, or user-installed `macFUSE` (`noappledouble,noapplexattr`).
- **Hardware-Aware &amp; Forensic**: Apple Silicon / Asahi Linux Anti-Brick, AMD Hackintosh Safety Mode (auto-disables `-accel hvf` on `AuthenticAMD`), `libproc` <5ms lock inspector, APFS Snapshot &amp; Time Machine Time-Travel, Keychain-backed BitLocker/LUKS2/VeraCrypt/FileVault unlock, and volatile `ram://` + APFS `clonefile` CoW overlays.

### <img src="docs/icons/linux.svg" width="18" height="18" align="absmiddle" alt="Linux" /> Linux Native 2-Tier Rust &amp; Universal `musl`
- **2-Tier, 1-Codebase Architecture**: Tier 1 Modern 64-bit Tauri v2 Desktop + Tier 2 Zero-GLIBC Static `musl` Core (`x86_64`, `aarch64`, `i686`, `armv7`) with Embedded Web UI (`unimount web`) and init-agnostic services (**systemd**, **OpenRC**, **runit**, **SysVinit**).
- **27 Linux-Exclusive Capabilities**: 1-Click **OS Rescue &amp; Chroot**, **LVM2** auto-activation, **Btrfs Subvolumes + Snapper/Timeshift Time-Travel**, Kernel 5.12+ non-destructive **`idmap`** UID translation, **SELinux `container_file_t`**, **Steam/Proton NTFS Guard**, **Flatpak Permission Bridge**, **OpenZFS Native Encryption**, **Docker/Podman/OCI Layer Inspector**, **Android Sparse (`.simg`)**, **RAM CoW Overlays (`overlayfs` + `tmpfs` + `BLKROSET=1`)**, **Chain-of-Custody Dual Hasher (`BLAKE3` + `SHA-256`)**, **Forensic `mdadm` R/O Reassembler**, **`ddrescue` Bad-Sector Cloning**, **`/dev/kmsg` Panic Watcher**, **SSHFS/NBD/iSCSI/Ceph RBD**, **QEMU/KVM `virtiofsd` Bridge**, **Waybar/Hyprland JSON**, **Starship/tmux prompt**, and **Hotplug Desktop Notifier**.

### <img src="docs/icons/windows.svg" width="18" height="18" align="absmiddle" alt="Windows" /> Windows Native Rust &amp; Classic (XP–11)
- **Strict Non-WSL Native Architecture**: Rust + Tauri v2 (WebView2) + `SYSTEM` Windows Service (`PRESHUTDOWN` 60s guard) + **WinFsp / WinBtrfs** + **QEMU WHPX** Micro-Linux Bridge + WiX Toolset v5 Enterprise `.msi`.
- **Windows Classic Edition (`windows-legacy/`)**: Zero WebView2, zero `.NET`, pure native Win32 C++ (`x64` &amp; `x86`) running from **Windows XP SP3 through Windows 11**.
- **Enterprise &amp; Forensics**: BitLocker CIM/WMI unlock, Windows Fast Startup Guard, PowerShell CLI completions, and Portable ZIP distributions.

### Universal Capabilities (All 4 Platforms)
- **Universal Disk Image &amp; Archive Mounter + 64 KB Magic-Bytes Detector**: Classifies and mounts `.qcow2`, `.vmdk`, `.vdi`, `.vhd`/`.vhdx`, `.iso`, `.dmg`, `.sparseimage`, `.img` (including multi-partition ChromeOS/Linux), `.squashfs`, `.erofs`, `.wim`, `.e01`/`.ex01`, `.aff`, `.chd`, `.simg`, `.zip`, `.tar*`, `.gz`, `.xz`, `.bz2`, `.zst`, `.7z`, `.rar`, `.ova`, `.ipsw`, and `.deb`.
- **Mount Profiles (1-Click)**: **Normal Mode**, **Forensic / Safe Mode** (strict 0-bit R/O everywhere), and **Minimalist Mode** (hides `EFI`/`MSR`/`Recovery`).
- **Per-UUID Rules, Smart Volume Naming &amp; Symlink Pins**: Persist mount policy (`rw`/`ro`/`ask`/`ignore`), custom names, custom icons, and symlink pins per `GPT UUID`.

---

## Installation &amp; Setup

Download prebuilt verified binaries and checksums (`SHA256SUMS.txt` &amp; `SHA256SUMS-bsd.txt`) from [**GitHub Releases (`v2.0.0`)**](https://github.com/mosyan/UniMount/releases/tag/v2.0.0):

### <img src="docs/icons/bsd.svg" width="18" height="18" align="absmiddle" alt="BSD" /> FreeBSD &amp; BSD Family (FreeBSD · NetBSD · OpenBSD · DragonFly BSD)

```sh
# FreeBSD 12 → 15.x Native Package (includes unimountd, unimount CLI/TUI, unimount-gui, rc.d & devd)
sudo pkg add ./unimount-2.0.0-freebsd-x86_64.pkg
sudo sysrc unimountd_enable="YES"
sudo service unimountd start

# Portable FreeBSD Bundle (.tar.xz)
sudo tar -xJf unimount-2.0.0-freebsd-x86_64.tar.xz -C /
sudo service unimountd onestart

# Universal POSIX BSD Installer (FreeBSD / NetBSD / OpenBSD / DragonFly BSD)
chmod +x install-unimount-bsd.sh && sudo ./install-unimount-bsd.sh

# Launch Native Desktop GUI, 4-Tab TUI, or CLI
unimount-gui          # Native GTK3 + WebKit2GTK 4.1 window
unimount tui          # 4-Tab interactive keyboard TUI
unimount status       # Partition & engine overview

# Tier-3 Ultra-Legacy Pure C++11 (non-Rust BSDs)
tar -xJf unimount-legacy-2.0.0-freebsd-x86_64.tar.xz
./unimount-legacy status
```

Complete BSD Family &amp; Kernel-Grade FreeBSD Guide: [`docs/BSD_GUIDE.md`](docs/BSD_GUIDE.md)

### <img src="docs/icons/macos.svg" width="18" height="18" align="absmiddle" alt="macOS" /> macOS (Big Sur 11 → macOS 27, Universal2 `arm64` + `x86_64`)

```zsh
# Official Universal2 PKG Installer
sudo installer -pkg UniMount-2.0.0-macos-universal.pkg -target /

# Homebrew Tap (Desktop GUI Cask & Headless CLI Formula)
brew tap mosyan/unimount https://github.com/mosyan/UniMount
brew install --cask mosyan/unimount/unimount-rust   # Native Rust Universal2 GUI + Menu Bar
brew install mosyan/unimount/unimount-rust          # Headless CLI + LaunchDaemon
```

Complete macOS Native Rust v2.0 Guide: [`docs/MACOS_GUIDE.md`](docs/MACOS_GUIDE.md)

### <img src="docs/icons/linux.svg" width="18" height="18" align="absmiddle" alt="Linux" /> Linux (Modern Desktop &amp; Universal 32/64-Bit Static `musl`)

```bash
# Debian / Ubuntu / Kali / Mint (Tier 1 Desktop)
sudo apt install ./unimount_2.0.0_amd64.deb

# Zero-GLIBC Static musl Core + Embedded Web UI (amd64 / arm64 / i386 / armhf)
sudo dpkg -i unimount-core_2.0.0_amd64.deb

# Fedora / RHEL / Rocky / openSUSE
sudo dnf install ./unimount-2.0.0-1.x86_64.rpm

# Arch Linux / Manjaro / CachyOS
sudo pacman -U ./unimount-2.0.0-1-x86_64.pkg.tar.zst

# Alpine Linux (musl + OpenRC) · Void Linux (runit) · Flatpak · Universal .run
sudo apk add --allow-untrusted ./unimount-2.0.0-r0.apk ./unimount-cli-2.0.0-r0.apk ./unimount-openrc-2.0.0-r0.apk
sudo xbps-install --repository=. unimount
flatpak install --user ./UniMount-2.0.0-linux-x86_64.flatpak
chmod +x UniMount-2.0.0-linux-x86_64.run && sudo ./UniMount-2.0.0-linux-x86_64.run
```

Complete Linux Native Guide: [`docs/LINUX_GUIDE.md`](docs/LINUX_GUIDE.md)

### <img src="docs/icons/windows.svg" width="18" height="18" align="absmiddle" alt="Windows" /> Windows (Modern 10/11 &amp; Classic XP SP3 → 11)

```powershell
# Modern Windows 10/11 Silent Enterprise MSI Install (x64 or x86)
msiexec /i UniMount-2.0.0-win-x64.msi /qn /norestart

# Classic Edition (Zero WebView2 / Zero .NET — Windows XP SP3 → 11)
msiexec /i UniMount-2.0.0-Legacy-x64.msi /qn

# Enable PowerShell CLI autocomplete
unimount completions powershell | Out-String | Invoke-Expression
```

Complete Windows Native &amp; WiX MSI Guide: [`docs/WINDOWS_GUIDE.md`](docs/WINDOWS_GUIDE.md)

---

## Official CLI (`unimount`) — Field Reference

```sh
# System Diagnostics, Live Status & Interactive Interfaces
unimount doctor --json
unimount status --json
unimount tui                                    # 4-Tab interactive ratatui TUI
unimount web                                    # Mint authenticated Embedded Web UI URL

# Cross-OS Mount, Unmount, Write-Blocker, Locks & Profiles
unimount mount "WINDOWS 11" --rw
unimount mount MACINTOSH --ro                   # Safe 0-bit Read-Only
unimount unmount "WINDOWS 11"
unimount locks /media/WINDOWS\ 11               # fstat (BSD) / libproc (macOS) / /proc (Linux)
unimount kill-eject ada0p4
unimount profile forensic                       # normal | forensic | minimalist

# Forensic Hashing, Health, Encrypted Volumes & Disk Images
unimount health ada0p9
unimount hash /dev/ada0p2                       # Streaming dual SHA-256 + BLAKE3
unimount unlock /dev/da0p1 --type geli --ro     # geli | luks2 | bitlocker | veracrypt | zfs
unimount mount-image ~/VMs/ubuntu.qcow2 --ro
unimount inspect ~/Downloads/evidence.e01

# FreeBSD Kernel-Grade Storage Hypervisor Commands (Phase 6)
unimount geom --json                            # Atomic sysctl kern.geom.confxml topology
unimount gnop create /dev/da0p1                 # Hardware-level GEOM 0-bit write-blocker (.nop)
unimount gnop destroy /dev/da0p1.nop
unimount gpart-backup ada0                      # Partition Table Time-Machine snapshot
unimount efi --json                             # UEFI Multi-Boot entries (efibootmgr)
unimount efi next 0004                          # 1-Click Next-Boot to Windows / macOS / Linux
unimount telemetry ada0 --json                  # Base-system camcontrol / nvmecontrol telemetry
unimount capsicum-inspect disk.qcow2 --json     # Capsicum cap_enter(2) sandboxed header inspect
unimount zfs datasets --json                    # OpenZFS dataset properties
unimount zfs bectl --json                       # FreeBSD Boot Environments (bectl)
unimount jails --json                           # Running FreeBSD Jails (jls)
unimount tarfs backup.tar.zst /media/backup     # FreeBSD 14+/15+ kernel tarfs(5) archive mount
```

Complete CLI Field Manual: [`docs/CLI_MANUAL.md`](docs/CLI_MANUAL.md) · `man unimount`

---

## Project Architecture &amp; Build from Source

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **BSD Family Native Rust Edition** | `bsd/crates/` | `unimount-core` (`geom_kernel.rs`, `zfs_freebsd.rs`, `capsicum.rs`, `hardware_bsd.rs`, `bsd_disk/`, `ufs2.rs`, `mount.rs`, `locks.rs`, `forensics.rs`, `dispatcher.rs`), `unimount-daemon` (`devd.seqpacket.pipe`, `getpeereid` UDS, Web UI), `unimount-cli` (+ 4-tab TUI) |
| **BSD Desktop Helpers &amp; Ports** | `bsd/helpers/`, `bsd/freebsd-port/`, `bsd/packaging/` | `unimount-bsd-webview.c` (GTK3 + WebKit2GTK 4.1), `unimount-bsd-gtk.c`, `unimount-bsd-gui.c`, `freebsd-port/` (`USES=cargo`, `@cli`/`@gui`), `build-bsd.sh`, `install-unimount-bsd.sh` |
| **BSD Ultra-Legacy C++11 Tier** | `bsd-legacy/` | Zero-Rust pure C++11 POSIX core &amp; `unimount-legacy` CLI + unit tests |
| **Linux Native Edition (Rust + Tauri v2)** | `linux/crates/` | Tier 1 Desktop + Tier 2 Static `musl` Core (`ufs2.rs`, `freebsd_bridge.rs`, `mount.rs`, `doctor.rs`, `crypto.rs`, `forensics.rs`, `virtiofs.rs`, `rescue.rs`) |
| **macOS Native Rust v2.0 (Universal2)** | `macos/crates/` | `unimount-core` (`ufs2.rs`, `freebsd_bridge.rs`, `vm_bridge.rs`, `apfs.rs`, `libproc_locks.rs`, `macho_guard.rs`, `keychain.rs`), `LaunchDaemon`, CLI &amp; Tauri App |
| **Windows Native &amp; Classic Editions** | `windows/`, `windows-legacy/` | Native Rust + Tauri v2 + `SYSTEM` Service + WiX MSI, plus Win32 C++ Classic (XP SP3 → Win 11) |
| **Hardened Vendored UFS2 Driver** | `vendor/fuse-ufs2-src/` | `fuse-ufs2-ng` with FreeBSD 12–15 Castagnoli CRC32C (`libufs/crc32c.c`) &amp; data-integrity fixes |
| **Shared Control Center UI** | `app/ui/` | Zero-dependency HTML/CSS/JS dashboard with i18n (`EN`/`ID`), Dark/Light themes, per-platform Engine cards &amp; Sibling OS-Root shields |
| **Automated Multi-OS CI/CD Gates** | `.github/workflows/` | `bsd.yml` (FreeBSD + NetBSD + OpenBSD), `linux.yml`, `macos-rust.yml`, `windows.yml`, `ufs2-regression-gate.yml`, `release.yml` |

### Building from Source

```sh
# BSD Family (FreeBSD / NetBSD / OpenBSD / DragonFly BSD)
cargo test --manifest-path bsd/Cargo.toml --workspace
sh bsd/packaging/build-bsd.sh               # Produces .tar.xz + FreeBSD .pkg
make -C bsd-legacy all test                 # Tier-3 Pure C++11 unimount-legacy

# Linux Native
cargo test --release --manifest-path linux/Cargo.toml --workspace
cargo build --release --manifest-path linux/Cargo.toml --workspace

# macOS Native Rust Universal2
cargo test --manifest-path macos/Cargo.toml --workspace
./macos/packaging/build-macos-universal.sh 2.0.0
```

---

## Third-Party Projects, Vendored Drivers &amp; License Attribution

UniMount stands on the shoulders of extraordinary open-source filesystem, virtualization, and forensics projects. We deeply respect the authors and maintainers of every upstream tool integrated or orchestrated by UniMount.

> **License Separation Notice:** UniMount's own source code (Rust crates, C/C++ helpers, UI, CLI, Ruby legacy daemon, scripts, and documentation) is licensed under the **MIT License**. Third-party filesystem drivers and CLI utilities retain their respective upstream licenses and are executed strictly as **separate CLI subprocess binaries** (never statically linked into UniMount's MIT-licensed binaries).

### 1. Core Compiled-In Frameworks (Permissive MIT / Apache-2.0)

| Project | Upstream Repository | License | Role |
| :--- | :--- | :--- | :--- |
| **Tauri v2** | [tauri-apps/tauri](https://github.com/tauri-apps/tauri) | Apache-2.0 / MIT | Compiled-in native desktop UI framework for Linux, macOS Rust v2.0, and Windows Native GUI apps |
| **ratatui** | [ratatui/ratatui](https://github.com/ratatui/ratatui) | MIT | Built-in 4-tab keyboard Terminal User Interface (`unimount tui`) across Linux, macOS, and BSD |

### 2. Vendored Third-Party Sources &amp; Binaries (`vendor/` — Bundled in macOS `.app`/`.pkg`/`.dmg`)

`scripts/build-app.sh` packages `vendor/` (including prebuilt macOS helpers in `vendor/bin/{fuse-ufs,fuse-ufs.probe,ntfs-3g}` while explicitly stripping `macfuse.dmg`) into the standalone macOS `.app`/`.pkg`/`.dmg`. Linux, Windows, and BSD releases do **not** bundle these binaries and instead use native kernel drivers or OS package managers.

| Project | Path in Repo | Upstream Repository | License | Role in UniMount |
| :--- | :--- | :--- | :--- | :--- |
| **fuse-ufs2** (+ FreeBSD `libufs`) | `vendor/fuse-ufs2-src` | [mkatiyar/fuse-ufs2](https://github.com/mkatiyar/fuse-ufs2) · [freebsd/freebsd-src](https://github.com/freebsd/freebsd-src) | GPL-2.0 / BSD-2-Clause | Tier 1 FreeBSD UFS2 FUSE driver, hardened by UniMount (`fuse-ufs2-ng`) for FreeBSD 12–15 CRC32C check-hashes ([Issue #6](https://github.com/mkatiyar/fuse-ufs2/issues/6), [PR #7](https://github.com/mkatiyar/fuse-ufs2/pull/7)) |
| **NTFS-3G** (`ntfs-3g-mac`) | `vendor/ntfs-3g-mac` | [tuxera/ntfs-3g](https://github.com/tuxera/ntfs-3g) · [gromgit/homebrew-fuse](https://github.com/gromgit/homebrew-fuse) | GPL-2.0 | NTFS Read-Write driver &amp; dirty/hibernation probe (`ntfs-3g.probe`, `ntfsfix`) |
| **e2fsprogs** (`fuse2fs`, `e2fsck`) | `vendor/e2fsprogs` | [tytso/e2fsprogs](https://github.com/tytso/e2fsprogs) | GPL-2.0 / LGPL-2.1 | EXT2/EXT3/EXT4 Read-Write FUSE driver (`fuse2fs`) &amp; consistency checker (`e2fsck`) |
| **ext4fuse** / **ext2fuse** | `vendor/ext4fuse-mac`, `vendor/ext2fuse-mac` | [gerard/ext4fuse](https://github.com/gerard/ext4fuse) | GPL-2.0 | Lightweight Read-Only EXT4 / legacy EXT2/3 FUSE fallback drivers on macOS |
| **GNU gettext** | `vendor/gettext` | [GNU gettext](https://www.gnu.org/software/gettext/) | GPL-3.0 / LGPL-2.1 | Localization runtime dependency for vendored C filesystem utilities |

### 3. External Optional Runtime Engines (Not Bundled — 1-Click Install in UI)

| Project | Upstream Repository | License | Role |
| :--- | :--- | :--- | :--- |
| **FreeBSD Project** | [freebsd/freebsd-src](https://github.com/freebsd/freebsd-src) | BSD-2-Clause | FreeBSD base-system GEOM/`gnop`/`bectl`/`tarfs`/Capsicum, UFS2 CRC32C spec, and Tier 2 `Micro-FreeBSD Bridge` |
| **bindfs** (`fusefs-bindfs`) | [mpartel/bindfs](https://github.com/mpartel/bindfs) | GPL-2.0 | Non-destructive bidirectional Linux UID `1000` ↔ BSD desktop UID mapping on FreeBSD EXT2/3/4 mounts |
| **apfs-fuse** | [sgan81/apfs-fuse](https://github.com/sgan81/apfs-fuse) | GPL-2.0 | Safe Read-Only Apple APFS container mounting on Linux &amp; FreeBSD (auto-patched for raw GEOM alignment) |
| **FUSE-T** / **macFUSE** *(optional)* | [macos-fuse-t/fuse-t](https://github.com/macos-fuse-t/fuse-t) · [macfuse/macfuse](https://github.com/macfuse/macfuse) | Apache-2.0 / Proprietary | Kext-less FUSE over NFSv4 (recommended) or optional local VFS FUSE backend on macOS |
| **WinFsp** | [winfsp/winfsp](https://github.com/winfsp/winfsp) | GPL-3.0 (FLOSS Exception) | User-mode filesystem proxy on Windows Native |
| **OpenZFS** | [openzfs/zfs](https://github.com/openzfs/zfs) | CDDL-1.0 | ZFS pool import/export, `zpool checkpoint`, native encryption, and Boot Environments |
| **QEMU** &amp; **virtiofsd** | [qemu/qemu](https://github.com/qemu/qemu) · [virtio-fs/virtiofsd](https://gitlab.com/virtio-fs/virtiofsd) | GPL-2.0 / Apache-2.0 | Hardware-accelerated Micro-VM bridges (KVM / HVF / AMD-safe TCG / WHPX), `qemu-nbd`/`qemu-img`, and `virtiofs` |
| **LKL (`lklfuse`)** | [lkl/linux](https://github.com/lkl/linux) | GPL-2.0 | Zero-VM user-space Linux kernel filesystem engine (Btrfs/XFS/F2FS) |
| **cryptsetup** / **Dislocker** / **VeraCrypt** | [cryptsetup](https://gitlab.com/cryptsetup/cryptsetup) · [dislocker](https://github.com/Aorimn/dislocker) · [VeraCrypt](https://github.com/veracrypt/VeraCrypt) | GPL-2.0+ / Apache-2.0 | LUKS/LUKS2, BitLocker, and VeraCrypt encrypted volume unlocking |
| **GNU ddrescue** &amp; **smartmontools** | [ddrescue](https://www.gnu.org/software/ddrescue/) · [smartmontools](https://www.smartmontools.org/) | GPL-2.0+ | Bad-sector forensic disk cloning &amp; S.M.A.R.T. health/temperature telemetry |

---

## Author &amp; Maintainers

- **Author &amp; Lead Engineer:** **Mochamad Syaiful Anwar** — [mosyans.web.id](https://mosyans.web.id) ([@mosyan](https://github.com/mosyan) · [@mosyans](https://github.com/mosyans))
- **Official Repository:** [github.com/mosyan/UniMount](https://github.com/mosyan/UniMount)

Released under the **MIT License**.
