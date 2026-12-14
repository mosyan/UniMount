# <img src="icons/bsd.svg" width="22" height="22" align="absmiddle" alt="BSD" /> UniMount BSD Family Native Guide (FreeBSD · NetBSD · OpenBSD · DragonFly BSD)

UniMount BSD Family Edition brings first-class native storage management, hardware-level 0-bit write-blocking, cross-OS filesystem mounting, and kernel-grade FreeBSD observability to **FreeBSD (12 → 15.x)**, **GhostBSD**, **NomadBSD**, **HardenedBSD**, **MidnightBSD**, **NetBSD**, **OpenBSD**, and **DragonFly BSD** — engineered as a **3-Tier Native Rust + Pure C++11 Architecture**.

---

## 3-Tier BSD Architecture

| Tier | Target Systems | Core Engine | User Interface | Service &amp; Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1 — Native Desktop &amp; Workstation** | FreeBSD 12 → 15.x, GhostBSD, NomadBSD (`x86_64`, `aarch64`) | Native Rust (`unimountd` + `unimount`) | **Native Desktop Window** (`unimount-gui` via GTK3 + WebKit2GTK 4.1, or zero-WebKit GTK3 fallback) + 4-Tab `ratatui` TUI + Embedded Web UI | `rc.d/unimountd` (`KEYWORD: shutdown`), `devd/unimount.conf`, Thunar 4.20 native RW/RO emblems + Places sync |
| **Tier 2 — Headless / Multi-BSD Rust Core** | FreeBSD, NetBSD, OpenBSD, DragonFly BSD (servers, SSH, Jails) | Native Rust (`unimountd` + `unimount`) | **4-Tab `ratatui` TUI** (`unimount tui`) + **Embedded Web UI** (`unimount web`) + `--json` CLI | Zero GTK/WebKit; `rc.d` (FreeBSD/NetBSD) or `rcctl` (OpenBSD); `getpeereid` UDS auth |
| **Tier 3 — Ultra-Legacy Pure C++11 (`bsd-legacy/`)** | EOL, 32-bit, or non-Rust BSD hosts | Standalone C++11 POSIX binary (`unimount-legacy`) | Lightweight POSIX CLI | Zero Rust, zero GTK, zero WebKit — compiles with base `c++` (`clang++` / `g++`) |

---

## Kernel-Grade FreeBSD Capabilities (Phase 6)

### 1. GEOM Kernel Framework (`geom_kernel.rs`)
- **Atomic `kern.geom.confxml` Topology Parser (`unimount geom --json`)**: Reads `sysctl -n kern.geom.confxml` directly from the kernel without fragile text scraping — extracting `DISK`, `PART`, `NOP`, `LINUX_LVM`, sector sizes, GPT labels, and raw UUIDs atomically.
- **Hardware-Level 0-Bit Write-Blocker &amp; Chaos Simulator (`gnop`)**:
  - `unimount gnop create /dev/da0p1` loads `geom_nop.ko` and creates `/dev/da0p1.nop` with `-w 100` (100% of writes rejected at the GEOM block layer).
  - Supports optional 4Kn sector simulation (`-S 4096`) and forensic latency/bad-sector chaos injection (`delay_ms`, `read_err_pct`).
  - `unimount gnop destroy /dev/da0p1.nop` cleanly tears down the provider.
- **Partition Table Time-Machine (`unimount gpart-backup <disk>`)**: Saves atomic GPT/MBR scheme snapshots via `gpart backup` into `/var/db/unimount/gpart-backups/<disk>-<timestamp>.gpart` (`0600`).
- **Allowlisted `kldload` Broker**: Safely loads only allowlisted storage modules on demand (`fusefs`, `geom_nop`, `geom_eli`, `geom_linux_lvm`, `geom_uzip`, `geom_mirror`, `geom_raid`, `tarfs`, `nullfs`, `unionfs`, `ext2fs`, `ctl`).
- **Native Kernel `tarfs(5)` Archive Mounter (`unimount tarfs <archive> <mp>`)**: Mounts `.tar`, `.tar.gz`, and `.tar.zst` archives directly in the FreeBSD 14+/15+ VFS kernel with zero FUSE overhead.

### 2. OpenZFS Deep Integration &amp; Boot Environments (`zfs_freebsd.rs`)
- **Isolated `altroot` Foreign Pool Import**: Always imports foreign ZFS pools with `zpool import -R /var/run/unimount/zfs/<pool> -N` so foreign `/` or `/usr` datasets can never collide with the running host.
- **1-Click `zpool checkpoint` Safety Net**: Creates a pool-wide checkpoint before R/W operations with instant `discard` or `--rewind-to-checkpoint` rollback.
- **Degraded Pool Rescue Mode**: Supports `zpool import -f -F -X -m -o readonly=on` for pools with missing SLOG/ZIL devices or damaged transactions.
- **Boot Environment Inspector (`bectl`)**: Lists (`unimount zfs bectl --json`) and safely mounts/unmounts FreeBSD Boot Environments for inspection.
- **Non-Root Delegation (`zfs allow`)**: Delegates `mount,unmount` on specific datasets to non-root desktop users.

### 3. Capsicum `cap_enter(2)` Sandbox, Real-Time `devd`, Telemetry, UEFI &amp; Jails
- **Capsicum Capability-Mode Magic-Bytes Inspector (`capsicum.rs`)**: `unimount capsicum-inspect <file>` opens the target descriptor, forks an isolated worker child, enters FreeBSD kernel capability mode via `libc::cap_enter(2)` (irrevocably dropping all ambient filesystem &amp; network syscalls), reads up to 64 KiB, and classifies untrusted `.qcow2`, `.vmdk`, `.vdi`, `.vhdx`, `.e01`, `.iso`, `.zst`, `.luks`, or archive headers safely.
- **Zero-Polling Real-Time `devd` Socket Listener**: `unimountd` connects directly to `/var/run/devd.seqpacket.pipe` (`SOCK_SEQPACKET`) for microsecond hotplug notifications on `DEVFS`/`GEOM` `CREATE`/`DESTROY`/`MEDIACHANGE` events.
- **Zero-`lsof` Lock Inspector (`locks.rs`)**: Uses base-system `fstat` (never requires `lsof` from ports) to identify locking PIDs and protect critical system processes during `unimount kill-eject`.
- **Base-System Drive Telemetry (`hardware_bsd.rs`)**: `unimount telemetry ada0 --json` reads model, serial, firmware, and NVMe health directly via `camcontrol identify` and `nvmecontrol logpage -p 2` (zero `smartmontools` dependency), plus `camcontrol rescan all`.
- **UEFI Multi-Boot Guard (`efibootmgr`)**: `unimount efi --json` lists all UEFI boot entries (`FreeBSD`, `OpenCore`, `Windows Boot Manager`, `Kali Linux`), and `unimount efi next <BootNum>` arms one-shot `BootNext` (`efibootmgr -n -b XXXX`).
- **FreeBSD Jails 1-Click `mount_nullfs`**: `unimount jails --json` (`jls --libxo json`) + `jail_mount_nullfs` RPC mounts host volumes safely (R/O or R/W) into Jail roots.

---

## Cross-OS Filesystems &amp; Desktop Integration on BSD

| Filesystem | Engine on BSD | Mode | Notes &amp; Automation |
| :--- | :--- | :--- | :--- |
| **FreeBSD UFS1 / UFS2 / FFS** | Native kernel `ufs` / `ffs` | R/W &amp; R/O | Zero FUSE overhead + 4-way Castagnoli CRC32C superblock health verifier + Host-OS root guard |
| **OpenZFS** | Native kernel `zfs` / `zpool` | R/W &amp; R/O | `altroot` isolation (`-R -N`), `zpool checkpoint`, `bectl` Boot Environments |
| **Linux EXT2 / EXT3 / EXT4** | Native kernel `ext2fs` + **`bindfs` UID Mapper** (`fuse-ext2` fallback) | R/W &amp; R/O | **Automatic non-destructive UID `1000 ↔ <BSD_UID>` mapping** via `fusefs-bindfs` so Linux `/home/<user>` (`0700`) opens R/W without altering on-disk Linux UIDs |
| **Apple APFS** | **FreeBSD-patched `apfs-fuse`** (1-Click source builder) | R/O | Automatically patches upstream `sgan81/apfs-fuse` (`<sys/endian.h>`, `DIOCGMEDIASIZE`, FUSE3, sector-aligned `pread()` to avoid raw-GEOM `EINVAL`) |
| **Windows NTFS &amp; exFAT** | `ntfs-3g` (`fusefs-ntfs`) &amp; `mount.exfat-fuse` (`fusefs-exfat`) | R/W &amp; R/O | Automatic `-o allow_other,uid=<desktop_uid>,gid=<desktop_gid>` |
| **Apple HFS+ / HFSX** | `hfsfuse` (`fusefs-hfsfuse`) | R/O | 1-Click install from **Engines &amp; Drivers** |
| **DragonFly HAMMER / HAMMER2** | Native kernel `hammer` / `hammer2` | R/W &amp; R/O | Native on DragonFly BSD |

### Native Thunar 4.20 &amp; GTK3 Places Integration
- Automatically syncs `~/.config/gtk-3.0/bookmarks` with `[RW]` / `[RO]` badges and removes stale unmounted entries.
- Installs custom UniMount SVG + PNG icons in `/usr/local/share/icons/hicolor/*/places/` and crisp **Thunar 4.20 emblems** (`emblem-unimount-rw` emerald / `emblem-unimount-ro` amber) in `/usr/local/share/icons/hicolor/*/emblems/`.
- Sets `metadata::emblems`, `metadata::thunar-highlight-color-background`/`foreground`, and `metadata::custom-icon*` via `/usr/local/bin/gio` with explicit user `HOME`, `XDG_RUNTIME_DIR`, and `DBUS_SESSION_BUS_ADDRESS`.

---

## Installation &amp; Service Setup

### 1. FreeBSD Native Package (`.pkg`) — Recommended
```sh
sudo pkg add ./unimount-2.0.0-freebsd-x86_64.pkg
sudo sysrc unimountd_enable="YES"
sudo service unimountd start
```

### 2. FreeBSD Ports Tree (`bsd/freebsd-port/` — `@gui` or `@cli` Flavor)
```sh
# Full Desktop (GTK3 + WebKit2GTK 4.1 GUI + CLI + Daemon)
cd bsd/freebsd-port && sudo make FLAVOR=gui install clean

# Headless Server / Jail (CLI + TUI + Daemon, zero GTK/WebKit)
cd bsd/freebsd-port && sudo make FLAVOR=cli install clean
```

### 3. Portable Bundle (`.tar.xz`) or Universal POSIX Installer
```sh
# Portable FreeBSD tarball
sudo tar -xJf unimount-2.0.0-freebsd-x86_64.tar.xz -C /
sudo service unimountd onestart

# Universal POSIX installer (FreeBSD / NetBSD / OpenBSD / DragonFly BSD)
chmod +x install-unimount-bsd.sh && sudo ./install-unimount-bsd.sh
```

### 4. Recommended Optional FUSE Drivers (FreeBSD)
```sh
sudo pkg install -y fusefs-ntfs fusefs-ext2 fusefs-exfat fusefs-hfsfuse fusefs-bindfs
# For Apple APFS raw partitions: click "1-Click Install apfs-fuse" inside unimount-gui -> Engines & Drivers
```

### 5. Tier-3 Ultra-Legacy Pure C++11 (`bsd-legacy/`)
```sh
make -C bsd-legacy all test
sudo install -m 755 bsd-legacy/unimount-legacy /usr/local/bin/unimount-legacy
unimount-legacy status
```

---

## Troubleshooting

- **FUSE mounts not visible to non-root desktop user**: Ensure `fusefs.ko` is loaded (`kldload fusefs`) and `vfs.usermount=1` is set if mounting as non-root; `unimountd` automatically passes `-o allow_other,uid=<uid>,gid=<gid>`.
- **Linux `/home/<user>` shows `Permission denied` on FreeBSD**: Install `fusefs-bindfs` (`sudo pkg install -y fusefs-bindfs` or 1-Click in **Engines &amp; Drivers**), then unmount &amp; remount the EXT4 partition — `unimountd` automatically activates `bsd_ext2fs+bindfs_uidmap` (`1000 ↔ <desktop_uid>`).
- **Thunar Places icons/emblems not refreshing**: Run `thunar -q` to restart Thunar and reload `icon-theme.cache` + GVFS emblem metadata.
- **Persistent GUI session**: `unimountd` persists `/var/run/unimount/web.session` (`0600`) across daemon restarts so `unimount-gui` reconnects seamlessly without session-expired prompts.
