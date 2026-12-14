# <img src="icons/macos.svg" width="22" height="22" align="absmiddle" alt="macOS" /> UniMount macOS Native Rust v2.0 Guide (Universal2 `arm64` + `x86_64`, Big Sur 11 → macOS 27)

UniMount macOS Native Rust v2.0 is a **Universal2 (`arm64` + `x86_64`)** cross-OS partition mounter, FreeBSD UFS2 CRC32C Safe-RW engine, forensic 0-bit write-blocker, encrypted volume unlocker, and universal disk image / archive mounter engineered natively for **Apple Silicon (M1–M4)**, **Intel Macs**, and **AMD/Intel Hackintosh** systems from **macOS 11 Big Sur through macOS 27**.

---

## 5-Crate Native Rust Workspace &amp; Split-Entitlement Darwin Helpers

| Component | Path | Role |
| :--- | :--- | :--- |
| **`unimount-core`** | `macos/crates/unimount-core/` | 26 native modules: `ufs2.rs` (4-way CRC32C parity), `freebsd_bridge.rs`, `vm_bridge.rs`, `apfs.rs`, `crypto.rs`, `keychain.rs`, `libproc_locks.rs`, `macho_guard.rs`, `platform_probe.rs`, `superblock.rs`, `magic.rs`, `forensics.rs`, `telemetry.rs`, `prompt_state.rs` |
| **`unimount-daemon`** | `macos/crates/unimount-daemon/` | Privileged Root `LaunchDaemon` (`com.unimount.daemon`) with Unix Domain Socket IPC + localhost HTTP/Web Control Center (`127.0.0.1:19845`) |
| **`unimount-cli`** | `macos/crates/unimount-cli/` | Unix Pro `--json` CLI + built-in 4-tab `ratatui` TUI (`unimount tui`) + Zsh/Bash/Fish completions |
| **`unimount-app`** | `macos/crates/unimount-app/` | Native **Tauri v2** Desktop Control Center (`unimount-gui`) &amp; Menu Bar integration |
| **`unimount-setup`** | `macos/crates/unimount-setup/` | 4-Step First-Run Setup Wizard (permissions, FUSE backend, daemon install) |
| **`unimount-da-guard`** | `macos/helpers/unimount-da-guard/` | Native Objective-C **DiskArbitration** guard helper (intercepts unwanted auto-mounts of protected/forensic partitions) |
| **`unimount-vm-helper`** | `macos/helpers/unimount-vm-helper/` | Split-entitlement **Virtualization.framework** helper (`com.apple.security.virtualization`) for Linux &amp; Micro-FreeBSD VMs |

---

## Hybrid FUSE Backend &amp; Hardware-Aware Architecture

UniMount keeps macOS distribution **100% open-source and legally clean** via a Hybrid Multi-Backend strategy:
- **Kext-less Mode (Recommended for Apple Silicon M1–M4 &amp; macOS 15.4+)**:
  - Supports Apple **FSKit (macOS 15.4+)**, **FUSE-T** (`brew install --cask macos-fuse-t/homebrew-cask/fuse-t` over loopback NFSv4), and native `/sbin/mount_nfs` with **0% kernel extensions**.
- **Optional `macFUSE` Mode**:
  - Never bundles proprietary `macFUSE` installers. If the user has `macFUSE` installed, UniMount automatically detects it and passes `noappledouble,noapplexattr` on foreign OS volumes to prevent `.DS_Store` / `._*` AppleDouble clutter.
- **Apple Silicon &amp; AMD Hackintosh Safety**:
  - **Dual-Homebrew Mach-O Slice Verifier (`macho_guard.rs`)**: Validates `arm64` vs `x86_64` binaries across `/opt/homebrew` and `/usr/local`.
  - **Asahi Linux / OpenCore EFI Protection**: Guards Apple Silicon stub partitions and Hackintosh OpenCore ESPs from accidental unmounts or writes.
  - **AMD Hackintosh Safety Mode**: Detects `AuthenticAMD` / `kern.hv_support=0` and automatically disables `-accel hvf`, falling back cleanly to `tcg,thread=multi` or zero-VM `lklfuse`.

---

## Cross-OS Filesystems, UFS2 Dual-Tier Safe-RW &amp; Forensics

| Filesystem | Engine on macOS | Mode | Protection &amp; Notes |
| :--- | :--- | :--- | :--- |
| **Windows NTFS** | Vendored `ntfs-3g` + `ntfs-3g.probe` | R/W &amp; R/O | Detects Windows Fast Startup / hibernation dirty bits and enforces Safe R/O |
| **Linux EXT2 / EXT3 / EXT4** | Vendored `fuse2fs` + `e2fsck` (`ext4fuse` R/O fallback) | R/W &amp; R/O | Automatic `noappledouble,noapplexattr` + Sibling Linux OS-Root Shield |
| **FreeBSD UFS2** | **Tier 1** `fuse-ufs2-ng` (non-`SU+J`) · **Tier 2** `Micro-FreeBSD Bridge` (`SU+J`) · **Tier 0** Safe R/O | R/W &amp; R/O | Full Castagnoli CRC32C SB + CG + Inode verification + Post-Unmount Integrity Sentinel (`CRASH_GUARD_UUIDS`) |
| **Btrfs / XFS / F2FS** | Virtualization.framework Micro-VM / `lklfuse` / QEMU TCG | R/W &amp; R/O | Automatic hardware virtualization probe |
| **OpenZFS** | OpenZFS on OS X (`zpool` / `zfs`) | R/W &amp; R/O | Safe pool import/export |
| **Apple APFS &amp; HFS+** | Native macOS kernel + APFS Snapshot &amp; Time Machine Time-Travel | R/W &amp; R/O | Snapshot listing, read-only snapshot mounting, and clone overlays |

### macOS-Exclusive Capabilities
- **`libproc` Open-File Lock Inspector (`libproc_locks.rs`)**: Identifies exact locking PIDs in <5 ms without slow `lsof` scans for 1-Click **Kill Lock &amp; Safe Eject**.
- **Universal Disk Image &amp; Archive Mounting + Genuine Volatile RAM-Overlay**:
  - Mounts `.dmg`, `.sparseimage`, `.iso`, `.img`, `.qcow2`, `.vmdk`, `.vdi`, `.vhdx`, `.e01`, `.aff`, `.erofs`, `.wim`, `.chd`, `.simg`, `.zip`, `.rar`, `.7z`, `.tar*`, `.gz`, `.xz`, `.bz2`, `.zst`, `.cpio`, `.cab`, `.deb`, `.xar`, `.ova`, `.ipsw`, and `.aar`/`.yaa`.
  - Non-root Finder readability (`chown` to console desktop user) plus genuine 256 MiB volatile `ram://` RAM-Overlay and APFS `clonefile` 0-bit Copy-on-Write overlays (`Discard` or `Commit`).
- **Keychain-Backed Unified Crypto**: Stores/retrieves passphrases securely via macOS Keychain (`launchctl asuser <uid> /usr/bin/security`) for **BitLocker**, **LUKS/LUKS2**, **VeraCrypt**, and **FileVault**.
- **Chain-of-Custody Forensics**: Streaming pure-Rust dual **SHA-256 + BLAKE3** hasher + `rdonly,noatime` 0-bit Write-Blocker.

---

## Installation &amp; Setup

### 1. Official Universal2 Installers (`.dmg` / `.pkg`)
Download from [**GitHub Releases (`v2.0.0`)**](https://github.com/mosyan/UniMount/releases/tag/v2.0.0):
```zsh
# Silent Universal2 PKG install (Apple Silicon & Intel/AMD)
sudo installer -pkg UniMount-2.0.0-macos-universal.pkg -target /
```

### 2. Homebrew Tap (Desktop Cask &amp; Headless CLI Formula)
```zsh
brew tap mosyan/unimount https://github.com/mosyan/UniMount

# Full macOS Native Rust Universal2 GUI App + Menu Bar + CLI
brew install --cask mosyan/unimount/unimount-rust

# Headless CLI + LaunchDaemon only
brew install mosyan/unimount/unimount-rust
```

### 3. Optional Recommended Engines
```zsh
# Kext-less FUSE-T (Recommended for Apple Silicon)
brew install --cask macos-fuse-t/homebrew-cask/fuse-t

# Optional Tier 2 Micro-FreeBSD Bridge (for native FreeBSD SU+J R/W)
sudo ./scripts/build-freebsd-bridge.sh
```

### 4. Build from Source
```zsh
# Run all macOS Rust unit tests
cargo test --manifest-path macos/Cargo.toml --workspace

# Build Universal2 .dmg, .pkg, and CLI tarballs
./macos/packaging/build-macos-universal.sh 2.0.0
```
