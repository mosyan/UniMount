<div align="center">
  <img src="app/ui/logo.png" alt="UniMount Logo" width="115" />
  <h1>UniMount</h1>
  <p><strong>Universal Cross-OS Partition Mounter, Hardened FreeBSD UFS2 Safe-RW Engine, Forensic 0-Bit Write-Blocker, Encrypted Drive Unlocker, Copy-on-Write Image Engine &amp; Multi-Boot Protection Suite for macOS, Linux &amp; Windows</strong></p>
  <p>
    <img src="https://img.shields.io/badge/macOS-11.0%2B%20Universal2%20(Rust%20v2.0)-000000?logo=apple" alt="macOS 11+ Universal2" />
    <img src="https://img.shields.io/badge/Linux-Native%20(Rust%20%2B%20Tauri%20v2)-FCC624?logo=linux&logoColor=black" alt="Linux Native" />
    <img src="https://img.shields.io/badge/Windows-10%2F11%20Native%20(Rust%20%2B%20Tauri%20v2)-0078D6?logo=windows" alt="Windows 10/11 Native" />
    <img src="https://img.shields.io/badge/Filesystems-NTFS%20%7C%20EXT4%20%7C%20UFS2%20%7C%20ZFS%20%7C%20Btrfs%20%7C%20XFS%20%7C%20APFS-3b82f6" alt="Filesystems" />
    <img src="https://img.shields.io/badge/Crypto-BitLocker%20%7C%20LUKS2%20%7C%20VeraCrypt-10b981" alt="Crypto" />
    <img src="https://img.shields.io/badge/UFS2%20Integrity-CRC32C%20Verified%20(FreeBSD%2012--15)-ef4444?logo=freebsd" alt="UFS2 Integrity" />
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

> *"Built out of real-world multi-OS tinkering — because one machine shouldn't need paid drivers or risky hacks just to read and write across operating systems safely."*

**UniMount** was born from the daily workflow of **Mochamad Syaiful Anwar** — a hands-on systems tinkerer (*opreker*) and multi-system enthusiast who regularly runs **macOS, Linux (Arch/Kali/Ubuntu/ChromeOS), Windows 11, FreeBSD 15, and Haiku** on the same physical machine, working heavily across both **GUI desktops** and **CLI terminal environments**.

Working across multi-boot partitions and virtual disk images has always been a minefield:
- **macOS** mounts **NTFS** read-only, has no native R/W for **EXT2/3/4**, **FreeBSD UFS2**, **Btrfs**, **XFS**, or **OpenZFS**, and silently pollutes foreign OS drives with `.DS_Store`, `.Spotlight-V100`, `.Trashes`, and `._*` AppleDouble clutter.
- **Legacy `fuse-ufs` (2013)** silently corrupts modern **FreeBSD 12–15 UFS2** volumes on the very first write (missing Castagnoli CRC32C check-hashes, ignoring `FS_SUJ`, `cg_initediblk` off-by-one resurrection of stale inodes, 32 KB heap over-read in `ufs_block_free`, and `ufs_truncate` data loss).
- **Windows Fast Startup** and **Linux `swsusp` hibernation** leave live hibernation state on disk that can be destroyed by careless cross-OS writes.
- Mounting **.qcow2**, **.vmdk**, **ChromeOS multi-partition `.img`**, or **BitLocker / LUKS2 / VeraCrypt** encrypted volumes usually requires juggling half a dozen brittle terminal commands.

**UniMount** unifies all of this into a single, safety-first, open-source, **GUI + CLI + Root Daemon** platform across **macOS, Linux, and Windows** — engineered for power users, sysadmins, DevOps engineers, and digital forensics analysts.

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

## 🛡️ FreeBSD 12–15 UFS2 Dual-Tier Safe-RW & Multi-Boot Hardening

Modern FreeBSD (12.x–15.x) enables **Castagnoli CRC32C metadata check-hashes** (`FS_METACKHASH`: `CK_SUPERBLOCK`, `CK_CYLGRP`, `CK_INODE`) and **Soft Updates Journaling** (`FS_SUJ = 0x0008`) by default. UniMount protects FreeBSD partitions end-to-end with a **Dual-Tier Safe-RW Architecture** plus **6 Hardware/Metadata Safety Guards**:

### Dual-Tier UFS2 Safe-RW Engine Matrix

| Tier | Engine | Supported UFS2 Configurations | Host Platforms | Safety Guarantee |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0 (Always-Safe Fallback)** | Kernel `ufs` R/O or `fuse-ufs` R/O | **All UFS1 / UFS2** (including dirty, corrupted, or `FS_SUJ` without VM) | macOS, Linux | **0-byte disk writes** (`-EROFS` enforced at FUSE & `bwrite` layers) |
| **Tier 1 (Fast Native FUSE R/W)** | **Hardened `fuse-ufs2-ng`** (`vendor/fuse-ufs2-src`) | Clean plain UFS2 & clean Soft Updates (`-U`, **non-`FS_SUJ`**) with `CK_SUPERBLOCK\|CK_CYLGRP\|CK_INODE` | macOS (macFUSE/FUSE-T), Linux (FUSE) | **Verified 100% clean** in QEMU/KVM FreeBSD 15.1 (`fsck_ufs -p` & `-n -f` **RC=0**, bit-exact SHA-256) |
| **Tier 2 (100% Native Kernel R/W)** | **`Micro-FreeBSD Bridge`** (`freebsd_bridge.rs`) | **All UFS2 including `FS_SUJ` (`SU+J`)**, ACLs, `chflags`, & native `fsck_ufs` | Linux (KVM), macOS (HVF / AMD-safe TCG), Windows (WHPX) | **0% corruption risk** — genuine FreeBSD kernel mounts single-partition passthrough & exports via loopback NFSv4 (`127.0.0.1`) |

#### What Was Fixed in Vendored `fuse-ufs2-ng` (`vendor/fuse-ufs2-src`)
- **FreeBSD 12–15 On-Disk ABI (`libufs/fs.h`, `libufs/dinode.h`)**: Added `fs_ckhash` (off `1304`), `fs_metackhash` (off `1308`), `cg_ckhash` (off `132`), `di_dirdepth` (off `240`), `di_ckhash` (off `244`), `FS_SUJ` (`0x0008`), `FS_METACKHASH` (`0x0200`), and `CK_*` flags — verified byte-exact (`sizeof(struct fs) == 1376`, `sizeof(struct ufs2_dinode) == 256`).
- **Bit-Exact Castagnoli CRC32C (`libufs/crc32c.c`)**: Recomputes `fs_ckhash` (zeroing runtime pointers in a clean serialization buffer), `cg_ckhash` across all CG write sites, and `di_ckhash` on every inode write & new inode-block initialization.
- **Clean Superblock Lifecycle (`op_init.c`, `op_destroy.c`, `op_fsync.c`)**: Marks `fs_clean = 0` on R/W mount, restores `fs_fmod = 0` & `fs_clean = 1` on unmount, writes **primary superblock only** (`sbwrite(ufs, 0)` — never clobbering backup superblocks), and calls `fsync()`.
- **Critical Upstream Data-Corruption Fixes**:
  - `cg_initediblk` off-by-one-block & write-order inversion (`fuse-inodealloc.c`) — prevents stale pre-reformat ghost inodes from surfacing as phantom `DUP/BAD` inodes.
  - `ufs_block_free()` 32 KB heap buffer over-read (`fuse-inodeops.c`) — fixed `fs_bsize` (32 KB) write from a 4 KB `fs_cgsize` heap buffer + closed memory leaks.
  - `ufs_truncate()` multi-block data-loss bug (`fuse-inodeops.c`) — replaced with accurate in-place trailing-fragment freeing, tail zeroing, and `inode->i_size` update before `ufs_write_inode()`.
  - `do_write()` multi-block short-write return value (`op_write.c`), `op_utimens()` `mtime = tv[1]` fix (`op_utimens.c`), `cs_ndir` leak (`IFDIR` → `DT_DIR`), `di_dirdepth = parent + 1` (`op_mkdir.c`), and strict `-EROFS` enforcement across all write ops + `bwrite()`.
- **Capability Signature (`fuse-ufs2-ng:crc32c_sb_cg_ino`)**: Embedded in `fuse-ufs.c` so UniMount automatically distinguishes rebuilt `fuse-ufs2-ng` binaries from unpatched legacy `fuse-ufs` binaries at runtime.

### The 6 Multi-Boot Protection Guards

1. **Pre-Mount Capability Negotiator & Strict Fail-Closed CRC32C Verifier (`ufs2.rs` / `unimountd.rb`)**
   - Uses a compile-time 256-entry `const CRC32C_TABLE` and zero-allocation 3-slice streaming updates to verify `fs_ckhash` and **every cylinder group's `cg_ckhash`** before mounting R/W.
   - Scans the `fuse-ufs` binary via a low-memory 64 KB streaming overlap detector for `fuse-ufs2-ng` capabilities.
   - **Strict fail-closed**: unreadable devices (`EACCES`/`ENOENT`), unrecognized magics, dirty flags (`fs_clean=0`, `fs_fmod!=0`, `FS_UNCLEAN`, `FS_NEEDSFSCK`), corrupted hashes, or unsupported `CK_INDIR|CK_DIR` flags are always downgraded to Safe Read-Only.
   - Clean `FS_SUJ` volumes automatically route to **Tier 2 (`Micro-FreeBSD Bridge`)** when installed, or safely fall back to Read-Only.
2. **Anti-Hygiene-Write-Paradox & Sibling OS-Root Protection Badge (`detect_sibling_os_root` + UI)**
   - Automatically identifies sibling OS root partitions (**FreeBSD** `/boot/kernel/kernel` or `/etc/rc.conf`+`/sbin/init`, **Linux** `/etc/os-release`+`init`/`systemd`, **Windows** `/Windows/System32`, **macOS** `SystemVersion.plist`).
   - Blocks root-directory clutter writes (`.metadata_never_index`, `.fseventsd/no_log`, `.VolumeIcon.icns`, `.nomedia`, `.trackerignore`, `.directory`) on sibling OS roots, enforces macFUSE `noappledouble,noapplexattr`, and displays a **`🛡 Sibling <OS> OS`** badge (plus a **`Superblock CRC32C Check-Hash Corrupted`** warning strip when `superblock_state == "corrupted"`) in the Control Center UI.
3. **Post-Unmount Integrity Sentinel & Crash-Recovery Guard (`verify_ufs2_post_unmount`)**
   - Immediately re-verifies `fs_clean == 1`, `fs_fmod == 0`, `fs_ckhash`, and all `cg_ckhash` values right after `umount`.
   - If an unclean unmount or driver crash is detected, UniMount automatically flags the partition UUID in **`CRASH_GUARD_UUIDS`** (forcing Read-Only on subsequent mounts) and warns the user *before* they reboot into FreeBSD. Running `Check Health` after FreeBSD repair automatically clears the guard once CRC32C verification passes.
4. **UFS2 Smart Disk Doctor & Safe Dry-Run Analyzer (`doctor.rs` / `freebsd_bridge.rs`)**
   - Deep read-only UFS2 health inspection reporting `fs_ckhash`, `cgs_scanned`, `bad_cgs`, `zero_time_cgs`, and `FS_SUJ` status in milliseconds.
   - `analyze_fsck_dry_run()` inspects `fsck_ufs -n -f` transcripts and **strictly blocks blind `fsck_ufs -y`** whenever `DUPS/BAD IN ROOT INODE` or `CANNOT ALLOCATE ROOT INODE` appears, preventing catastrophic inode-2 root reallocation.
5. **Cross-OS Hibernation & Fast Startup Guards**
   - Detects Windows Fast Startup / hibernation dirty bits on NTFS and active Linux `swsusp` hibernation images in swap partitions, automatically enforcing Safe Read-Only fallback.
6. **Automated CI/CD UFS2 Regression Gate (`.github/workflows/ufs2-regression-gate.yml`)**
   - Every push/PR touching UFS2 code runs 4 automated gates: FreeBSD 15.1 C struct ABI verification, Rust `unimount-core` test suite (42+ tests), Linux/macOS `ufs2.rs` parity check, and Ruby CRC32C / Bash / UI JS lint checks.

---

## ✨ Complete Feature Matrix (macOS · Linux · Windows)

### 1. Multi-OS Partition Mounting & Protection
- **Full Read-Write Support:**
  - **NTFS** (`ntfs3` kernel on Linux / `ntfs-3g` on macOS & fallback)
  - **EXT2/3/4** (native kernel on Linux / `fuse2fs` + `e2fsck` on macOS)
  - **FreeBSD UFS2** (Tier 1 hardened `fuse-ufs2-ng` for non-`SU+J` / Tier 2 `Micro-FreeBSD Bridge` for native `SU+J` / Tier 0 Safe R/O)
  - **OpenZFS** (`zpool` import/export)
  - **Btrfs / XFS / F2FS / exFAT / FAT32 / HFS+** (native kernel on Linux; `lklfuse` / Apple Virtualization.framework + VirtioFS / AMD-safe TCG QEMU bridge on macOS; WHPX on Windows)
  - **Apple APFS** (native on macOS; safe Read-Only `apfs-fuse` on Linux)
- **Hardware-Aware macOS Support (macOS 11 Big Sur → 27 Golden Gate):**
  - Universal2 (`arm64` + `x86_64`), Dual-Homebrew Mach-O Slice Verifier, Apple Silicon / Asahi Linux Anti-Brick & OpenCore EFI protection, and **AMD Hackintosh Safety Mode** (automatically disables `-accel hvf` when `AuthenticAMD` / `kern.hv_support=0` and uses `tcg,thread=multi` or `lklfuse`).
- **Linux Native Power Features:**
  - **1-Click Linux OS Rescue & Chroot Mount**, **Btrfs Subvolumes / Snapper / Timeshift Time-Travel**, **Steam & Proton NTFS Library Guard**, **0-Bit Physical Partition RAM CoW Sandbox (`overlayfs` + `tmpfs`)**, **1-Click QEMU/KVM `virtiofsd` Bridge**, **USB 2.0 Bottleneck Detector**, and **LUKS2 TPM2/FIDO2 Token Detection**.
- **Per-UUID Rules & Smart Volume Naming:** Binds mount policies (`rw`, `ro`, `ask`, `ignore`), custom labels, GParted label auto-sync, custom OS icons, and **Custom Symlink Pins** (e.g., `~/mnt/kali`) directly to each partition's `GPT UUID`.

### 2. Forensic & Reliability Tools
- **🛡 1-Click 0-Bit Write-Blocker (Strict Read-Only):** Enforces kernel `BLKROSET=1` (Linux) or FUSE `rdonly,noatime` (macOS) so **0 bytes** are ever written to evidence media.
- **🔐 Chain-of-Custody Pure-Rust Dual Hasher (`SHA-256` + `BLAKE3`) & GNU `ddrescue` Bad-Sector Cloning** with live read-only mounting.
- **🩺 Smart Disk Doctor & Dirty Bit Fixer:** Live superblock inspection (`clean` / `dirty` / `hibernated` / `corrupted`), UFS2 CRC32C CG health scanner, and safe offline repair (`ntfsfix -d`, `e2fsck -p`, `fsck.exfat -p`, `fsck.vfat -p`, `fsck.hfsplus -f`).
- **🔒 Anti-Gagal Eject (`libproc` <5ms on macOS / `/proc` on Linux):** Identifies exact locking PIDs and provides 1-click **Kill Lock & Safe Eject**.
- **📊 Drive Card Telemetry:** Engine badge, Sibling OS badge, capacity bar, live **S.M.A.R.T. temperature & health**, and **Quick I/O Benchmark**.

### 3. Encrypted Drives, Images, Archives & Copy-on-Write Overlay
- **🔐 Encrypted Drives:** Unlock **Windows BitLocker** (`dislocker` / `cryptsetup`), **Linux LUKS / LUKS2** (`cryptsetup`), and **VeraCrypt** containers (`.hc`/`.tc`).
- **🧬 Temporary Writable Overlay (Copy-on-Write):** Mount Read-Only images with a temporary CoW overlay (`hdiutil -shadow`, `qemu-img` `.qcow2`, or Linux `overlayfs` + `tmpfs`), then **Discard** (0 changes to original) or **Commit** on unmount.
- **📦 Universal Image & Archive Mounter + Magic-Bytes Detector:** Reads the first 64 KB + UDIF trailer to classify **QCOW2, VMDK, VDI, VHD/VHDX, ISO9660, SquashFS, EROFS, WIM, E01/Ex01, AFF, CHD, LUKS, BitLocker, GPT/MBR Raw, DMG/SparseImage, IPSW/OVA, and ZIP/TAR/GZ/XZ/ZST/BZ2/7z/RAR**, including multi-partition ChromeOS/Linux `.img` files.
- **🔍 Image Inspector & Quick Convert:** Preview partition tables/archive contents before mounting, and convert between `.vmdk`, `.qcow2`, `.vdi`, `.raw`, and `.iso`.

### 4. Control Center, Tray / Menu Bar & Diagnostics
- **⚡ Mount Profiles (1-Click):** **🟢 Normal Mode**, **🛡 Forensic / Safe Mode** (strict R/O everywhere), and **🧹 Minimalist Mode** (hides `EFI`, `MSR`, and `Recovery`).
- **📌 Recent & Pinned Images** + **📦 1-Click Export Debug Bundle (`.zip`)**.

---

## ⚖️ FUSE Architecture & Licensing (Mac Intel & Apple Silicon)

UniMount supports a **Hybrid Multi-Backend** FUSE strategy so it remains **100% open-source, free (Rp 0), and legally redistributable**:
- **Kext-less Mode (Recommended for Apple Silicon M1–M4 & Public Distribution):** Works with **FSKit (macOS 15.4+)**, **FUSE-T** (`brew install --cask macos-fuse-t/homebrew-cask/fuse-t`), and Apple's native **Loopback NFSv4** (`/sbin/mount_nfs`) — requiring **0% kernel extensions**.
- **Optional macFUSE Mode:** UniMount never bundles proprietary `macFUSE` v4/v5 installers. If `macFUSE` is already installed on your Mac, UniMount automatically detects it and passes `noappledouble,noapplexattr` on foreign drives.

---

## 📦 Installation & Setup

### macOS — Homebrew Tap (CLI + Completions + Man Page + GUI Cask)

```zsh
brew tap mosyan/unimount
brew install unimount-rust          # macOS Native Rust Universal2 CLI + Daemon (Recommended)
brew install --cask unimount-rust   # macOS Native Rust Universal2 GUI App & Menu Bar
# Legacy v1.0 Ruby Edition:
brew install unimount               # Official CLI + man page + Zsh/Bash/Fish completions
brew install --cask unimount        # (Optional) UniMount.app GUI & Menu Bar
```

**Rebuild Hardened `fuse-ufs2-ng` on macOS (for Tier 1 Safe UFS2 non-`SU+J` R/W):**
```zsh
cd vendor/fuse-ufs2-src
./configure && make
# UniMount automatically detects `fuse-ufs2-ng:crc32c_sb_cg_ino` in the rebuilt binary!
```

### Linux Native (Rust + Tauri v2 + systemd)

```bash
# Build & test core workspace from source
cargo test --release --manifest-path linux/Cargo.toml -p unimount-core
cargo build --release --manifest-path linux/Cargo.toml --workspace
```

📘 **Complete Linux Native Guide:** [`docs/LINUX_GUIDE.md`](docs/LINUX_GUIDE.md)

### Optional Tier 2 — Micro-FreeBSD Bridge (Native FreeBSD `SU+J` R/W on Linux & macOS)

```bash
# Downloads & prepares official FreeBSD 15.1-RELEASE VM image (single-partition passthrough)
sudo ./scripts/build-freebsd-bridge.sh
# Once ready, UniMount automatically routes clean FS_SUJ R/W mounts to Tier 2!
```

### Windows Native (Enterprise MSI Installer · Strict Non-WSL)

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
unimount status --json | jq '.partitions[] | {bsd: .bsd_name, fs: .filesystem, state: .superblock_state, sibling: .sibling_os_root, mp: .mount_point}'

# Mount, Unmount, Write-Blocker & Mount Profiles
unimount mount WINDOWS_11 --rw
unimount mount FREEBSD_ROOT --ro        # Safe 0-bit Read-Only
unimount unmount WINDOWS_11             # or: unimount eject WINDOWS_11
unimount write-blocker disk0s9 on
unimount profile forensic

# Disk Doctor (includes full UFS2 CRC32C SB + CG scanner), Lock Inspector & Encrypted Unlock
unimount health /dev/sda9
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
| **Linux Native Edition (Rust + Tauri v2)** | `linux/crates/` | `unimount-core` (`ufs2.rs`, `freebsd_bridge.rs`, `superblock.rs`, `mount.rs`, `doctor.rs`, `crypto.rs`, `forensics.rs`, `virtiofs.rs`, `rescue.rs`), `unimount-daemon`, `unimount-cli`, `unimount-app`, `unimount-setup` |
| **macOS Native Rust v2.0 (Universal2)** | `macos/crates/` | `unimount-core` (`ufs2.rs`, `freebsd_bridge.rs`, `vm_bridge.rs`, `apfs.rs`, `libproc_locks.rs`, `macho_guard.rs`, `platform_probe.rs`, `keychain.rs`), LaunchDaemon, CLI & Tauri App |
| **Windows Native Edition (Rust + Tauri v2)** | `windows/` | Native non-WSL Windows service (`PRESHUTDOWN` guard), WinFsp, QEMU WHPX, WiX Enterprise MSI |
| **Hardened Vendored UFS2 Driver** | `vendor/fuse-ufs2-src/` | `fuse-ufs2-ng` with Castagnoli CRC32C (`libufs/crc32c.c`), `cg_initediblk`/`ufs_block_free`/`ufs_truncate`/`op_write`/`op_utimens`/`cs_ndir`/`di_dirdepth` fixes & `FS_SUJ` guard |
| **Legacy macOS Ruby Daemon** | `daemon/unimountd.rb` | Privileged macOS v1.0 daemon with table-accelerated Ruby UFS2 CRC32C guard, Sibling OS Shield, Post-Unmount Sentinel & HTTP API (`127.0.0.1:19845`) |
| **Control Center UI** | `app/ui/` | Zero-dependency HTML/CSS/JS dashboard with i18n (`EN`/`ID`), Dark/Light themes, Sibling OS-Root badges & corrupted superblock alerts |
| **Build & Bridge Scripts** | `scripts/` | `build-freebsd-bridge.sh`, `hvf-linux-bridge.sh`, `build-app.sh`, `build-pkg.sh`, `build-dmg.sh`, `install-all-root.sh`, `install-cli.sh` |
| **Automated CI/CD Gates** | `.github/workflows/` | `ufs2-regression-gate.yml`, `linux.yml`, `macos-rust.yml`, `windows.yml`, `release.yml` |

To build macOS `.app`, `.pkg`, and `.dmg` from source:

```zsh
./scripts/build-app.sh
./scripts/build-pkg.sh
./scripts/build-dmg.sh
```

---

## 🙏 Third-Party Projects, Vendored Drivers & License Attribution

UniMount stands on the shoulders of extraordinary open-source filesystem, virtualization, and forensics projects. We deeply respect the authors and maintainers of every upstream tool integrated or orchestrated by UniMount.

> **License Separation Notice:** UniMount's own source code (Rust crates, UI, CLI, Ruby daemon, scripts, and documentation) is licensed under the **MIT License**. Third-party filesystem drivers and CLI utilities retain their respective upstream licenses and are executed strictly as **separate CLI subprocess binaries** (never statically linked into UniMount's MIT-licensed binaries).

### 1. Core Compiled-In Frameworks (Permissive MIT / Apache-2.0)

| Project | Upstream Repository | License | Role |
| :--- | :--- | :--- | :--- |
| **Tauri v2** | [tauri-apps/tauri](https://github.com/tauri-apps/tauri) | Apache-2.0 / MIT | Compiled-in native desktop UI framework for Linux, macOS Rust v2.0, and Windows Native GUI apps |

### 2. Vendored Third-Party Sources & Binaries (`vendor/` — Bundled in macOS `.app`/`.pkg`/`.dmg`)

`scripts/build-app.sh` packages `vendor/` (including prebuilt macOS helpers in `vendor/bin/{fuse-ufs,fuse-ufs.probe,ntfs-3g}` while explicitly stripping `macfuse.dmg`) into the standalone macOS `.app`/`.pkg`/`.dmg`. Linux and Windows releases do **not** bundle these binaries and instead use native kernel drivers or OS package managers.

| Project | Path in Repo | Upstream Repository | License | Role in UniMount |
| :--- | :--- | :--- | :--- | :--- |
| **fuse-ufs2** (+ FreeBSD `libufs`) | `vendor/fuse-ufs2-src` (+ `vendor/bin/fuse-ufs`) | [mkatiyar/fuse-ufs2](https://github.com/mkatiyar/fuse-ufs2) · [freebsd/freebsd-src](https://github.com/freebsd/freebsd-src) | GPL-2.0 / BSD-2-Clause | Tier 1 FreeBSD UFS2 FUSE driver, hardened by UniMount (`fuse-ufs2-ng`) for FreeBSD 12–15 CRC32C check-hashes & integrity — fixes contributed upstream ([Issue #6](https://github.com/mkatiyar/fuse-ufs2/issues/6), [PR #7](https://github.com/mkatiyar/fuse-ufs2/pull/7)) |
| **NTFS-3G** (`ntfs-3g-mac`) | `vendor/ntfs-3g-mac` (+ `vendor/bin/ntfs-3g`) | [tuxera/ntfs-3g](https://github.com/tuxera/ntfs-3g) · [gromgit/homebrew-fuse](https://github.com/gromgit/homebrew-fuse) | GPL-2.0 | NTFS Read-Write driver & dirty/hibernation probe (`ntfs-3g.probe`, `ntfsfix`) on macOS |
| **e2fsprogs** (`fuse2fs`, `e2fsck`) | `vendor/e2fsprogs` | [tytso/e2fsprogs](https://github.com/tytso/e2fsprogs) | GPL-2.0 / LGPL-2.1 | EXT2/EXT3/EXT4 Read-Write FUSE driver (`fuse2fs`) & consistency checker (`e2fsck`) |
| **ext4fuse** | `vendor/ext4fuse-mac` | [gerard/ext4fuse](https://github.com/gerard/ext4fuse) | GPL-2.0 | Lightweight Read-Only EXT4 FUSE fallback driver on macOS |
| **ext2fuse** | `vendor/ext2fuse-mac` | [ext2fuse](https://sourceforge.net/projects/ext2fuse/) | GPL-2.0 | Legacy EXT2/EXT3 FUSE compatibility driver on macOS |
| **GNU gettext** | `vendor/gettext` | [GNU gettext](https://www.gnu.org/software/gettext/) | GPL-3.0 / LGPL-2.1 | Localization runtime dependency for vendored C filesystem utilities |

### 3. External Optional Runtime Engines (Not Bundled — 1-Click Install in UI)

The following tools are **never bundled or redistributed** inside UniMount's repository or installers (`.app`/`.pkg`/`.dmg`/`.msi`/Linux packages). UniMount detects them automatically when present and provides built-in **1-Click Install buttons** inside the **Engines & Drivers** tab (delegating safely to Homebrew, `apt`/`pacman`/`dnf`/`zypper`, `winget`, or `scripts/build-freebsd-bridge.sh`):

| Project | Upstream Repository | License | Role |
| :--- | :--- | :--- | :--- |
| **FreeBSD Project** | [freebsd/freebsd-src](https://github.com/freebsd/freebsd-src) | BSD-2-Clause | Official FreeBSD 15.1 VM image for Tier 2 `Micro-FreeBSD Bridge` (native `SU+J` R/W) & UFS2 CRC32C specification |
| **FUSE-T** | [macos-fuse-t/fuse-t](https://github.com/macos-fuse-t/fuse-t) | Apache-2.0 | Kext-less FUSE backend over loopback NFSv4 for Apple Silicon & Intel macOS |
| **macFUSE** *(optional)* | [macfuse/macfuse](https://github.com/macfuse/macfuse) | Proprietary / BSD | Optional user-installed local VFS FUSE backend on macOS (never bundled) |
| **WinFsp** | [winfsp/winfsp](https://github.com/winfsp/winfsp) | GPL-3.0 (FLOSS Exception) | User-mode filesystem proxy on Windows Native |
| **OpenZFS** | [openzfs/zfs](https://github.com/openzfs/zfs) · [openzfsonosx/openzfs-fork](https://github.com/openzfsonosx/openzfs-fork) | CDDL-1.0 | ZFS pool import/export (`zpool`) |
| **QEMU** &amp; **virtiofsd** | [qemu/qemu](https://github.com/qemu/qemu) · [virtio-fs/virtiofsd](https://gitlab.com/virtio-fs/virtiofsd) | GPL-2.0 / Apache-2.0 | Hardware-accelerated Micro-VM bridges (KVM / HVF / AMD-safe TCG / WHPX), `qemu-nbd`/`qemu-img`, and `virtiofs` sharing |
| **LKL (`lklfuse`)** | [lkl/linux](https://github.com/lkl/linux) | GPL-2.0 | Zero-VM user-space Linux kernel filesystem engine (Btrfs/XFS/F2FS on AMD Hackintosh) |
| **cryptsetup** | [cryptsetup/cryptsetup](https://gitlab.com/cryptsetup/cryptsetup) | GPL-2.0+ | LUKS / LUKS2, BitLocker (`bitlk`), and VeraCrypt (`tcrypt`) unlocking |
| **Dislocker** | [Aorimn/dislocker](https://github.com/Aorimn/dislocker) | GPL-2.0 | BitLocker volume decryption on macOS & Linux |
| **VeraCrypt** | [veracrypt/VeraCrypt](https://github.com/veracrypt/VeraCrypt) | Apache-2.0 / TrueCrypt | VeraCrypt encrypted container mounting |
| **apfs-fuse** | [sgan81/apfs-fuse](https://github.com/sgan81/apfs-fuse) | GPL-2.0 | Safe Read-Only Apple APFS container mounting on Linux |
| **GNU ddrescue** &amp; **smartmontools** | [GNU ddrescue](https://www.gnu.org/software/ddrescue/) · [smartmontools](https://github.com/smartmontools/smartmontools) | GPL-2.0+ | Bad-sector forensic disk cloning & live S.M.A.R.T. health/temperature telemetry |

---

## 👥 Author & Maintainers

- **Author & Lead Engineer:** **Mochamad Syaiful Anwar** — [mosyans.web.id](https://mosyans.web.id)
- **Official Repository:** [github.com/mosyan/UniMount](https://github.com/mosyan/UniMount) ([@mosyan](https://github.com/mosyan))

Released under the **MIT License**.
