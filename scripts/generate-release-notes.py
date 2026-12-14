#!/usr/bin/env python3
"""
Generate a comprehensive Multi-OS & Multi-Architecture GitHub Release Markdown
page for UniMount, automatically linking only assets that actually exist in the
release asset set (zero dead links!).

Usage:
  python3 scripts/generate-release-notes.py --tag v1.0.0 --version 1.0.0 --assets-dir /path/to/assets [--extra-assets a.dmg,b.pkg] > release_notes.md
"""

import argparse
import os
from pathlib import Path


def link(base_url: str, available: set[str], filename: str, label: str) -> str:
    if filename in available:
        return f"[{label}]({base_url}/{filename})"
    return ""


def join_links(items: list[str], sep: str = " &nbsp;·&nbsp; ") -> str:
    cleaned = [x for x in items if x]
    return sep.join(cleaned) if cleaned else "—"


def generate_markdown(repo: str, tag: str, ver: str, available: set[str]) -> str:
    base = f"https://github.com/{repo}/releases/download/{tag}"
    raw_base = f"https://raw.githubusercontent.com/{repo}/main"

    def L(fname: str, label: str) -> str:
        return link(base, available, fname, label)

    # Row builders — Desktop & Workstation Matrix
    mac_primary = join_links([
        L(f"UniMount-{ver}-macos-universal.dmg", "**Universal2 DMG**"),
        L(f"UniMount-{ver}-macos-universal.pkg", "**Universal2 PKG**"),
        L(f"UniMount-{ver}-macos-arm64.dmg", "Apple Silicon DMG"),
        L(f"UniMount-{ver}-macos-x86_64.dmg", "Intel/AMD DMG"),
        L(f"UniMount-{ver}.dmg", "Legacy DMG"),
        L(f"UniMount-{ver}.pkg", "Legacy PKG"),
    ])
    mac_cli = join_links([
        L(f"unimount-cli-{ver}-macos-universal.tar.gz", "**CLI Universal** `.tar.gz`"),
        L(f"unimount-cli-{ver}-macos-arm64.tar.gz", "CLI `arm64`"),
        L(f"unimount-cli-{ver}-macos-x86_64.tar.gz", "CLI `x86_64`"),
    ])

    win_x64_modern = join_links([
        L(f"UniMount-{ver}-win-x64.msi", "**MSI**"),
        L(f"UniMount-Setup-{ver}-win-x64.exe", "Setup EXE"),
        L(f"UniMount-{ver}-Modern-win-x64-Portable.zip", "Portable ZIP"),
    ])
    win_x86_modern = join_links([
        L(f"UniMount-{ver}-win-x86.msi", "**MSI**"),
        L(f"UniMount-Setup-{ver}-win-x86.exe", "Setup EXE"),
    ])
    win_x64_classic = join_links([
        L(f"UniMount-{ver}-Legacy-x64.msi", "**Classic MSI**"),
        L(f"UniMount-{ver}-Legacy-x64-Portable.zip", "Portable ZIP"),
        L(f"UniMount-Classic-{ver}-win-x64.msi", "Legacy MSI"),
    ])
    win_x86_classic = join_links([
        L(f"UniMount-{ver}-Legacy-x86.msi", "**Classic MSI**"),
        L(f"UniMount-{ver}-Legacy-x86-Portable.zip", "Portable ZIP"),
    ])
    win_whpx = L(f"UniMount-{ver}-WHPX-MicroLinux-VM.zip", "WHPX Micro-Linux VM")

    lin_x64_deb = join_links([
        L(f"unimount_{ver}_amd64.deb", "**Desktop .deb**"),
        L(f"unimount-core_{ver}_amd64.deb", "Core .deb"),
    ])
    lin_x64_rpm = join_links([
        L(f"unimount-{ver}-1.x86_64.rpm", "**Desktop .rpm**"),
        L(f"unimount-core-{ver}-1.x86_64.rpm", "Core .rpm"),
    ])
    lin_x64_univ = join_links([
        L(f"UniMount-{ver}-linux-x86_64.AppImage", "**AppImage**"),
        L(f"UniMount-{ver}-linux-x86_64.flatpak", "**Flatpak**"),
        L(f"UniMount-{ver}-linux-x86_64.run", ".run"),
        L(f"unimount-{ver}-linux-x86_64.tar.xz", ".tar.xz"),
    ])
    lin_x64_distros = join_links([
        L(f"unimount-{ver}-1-x86_64.pkg.tar.zst", "**Arch** `.pkg.tar.zst`"),
        L(f"unimount-{ver}_1.x86_64.xbps", "**Void** `.xbps`"),
        L(f"unimount-{ver}-r0.apk", "**Alpine** `.apk`"),
        L(f"unimount-gui-{ver}-r0.apk", "Alpine GUI"),
        L(f"unimount-cli-{ver}-r0.apk", "Alpine CLI"),
        L(f"unimount-openrc-{ver}-r0.apk", "Alpine OpenRC"),
    ])

    bsd_freebsd_pkg = join_links([
        L(f"unimount-{ver}-freebsd-x86_64.pkg", "**FreeBSD .pkg**"),
        L(f"unimount-{ver}.pkg", "**FreeBSD .pkg**"),
    ])
    bsd_freebsd_port = join_links([
        L(f"unimount-{ver}-freebsd-x86_64.tar.xz", "**Portable `.tar.xz`**"),
        L("install-unimount-bsd.sh", "**`install-unimount-bsd.sh`**"),
    ])
    bsd_legacy_pkg = join_links([
        L(f"unimount-legacy-{ver}-freebsd-x86_64.tar.xz", "**C++11 Legacy `.tar.xz`**"),
    ])
    bsd_installer = L("install-unimount-bsd.sh", "**`install-unimount-bsd.sh`**")
    sha_bsd_link = L("SHA256SUMS-bsd.txt", "**`SHA256SUMS-bsd.txt`**")

    # Static musl 4-arch rows
    musl_rows = []
    specs = [
        ("`x86_64` (64-bit PC / Server)", "x86_64", "amd64", "x86_64"),
        ("`aarch64` (ARM64 / SBC / Server)", "aarch64", "arm64", "aarch64"),
        ("`i686` (32-bit Legacy x86)", "i686", "i386", "i686"),
        ("`armv7` (32-bit ARM / Raspberry Pi)", "armv7", "armhf", "armv7hl"),
    ]
    for label, arch, deb_a, rpm_a in specs:
        deb_l = L(f"unimount-core_{ver}_{deb_a}.deb", f"**`.deb`** (`{deb_a}`)")
        rpm_l = L(f"unimount-core-{ver}-1.{rpm_a}.rpm", f"**`.rpm`** (`{rpm_a}`)")
        run_l = L(f"UniMount-{ver}-linux-{arch}-static.run", "**`.run`** (POSIX)")
        tar_l = join_links([
            L(f"unimount-{ver}-linux-{arch}-static.tar.xz", "`.tar.xz`"),
            L(f"unimount-{ver}-linux-{arch}-static.tar.gz", "`.tar.gz`"),
        ])
        if any([deb_l, rpm_l, run_l, tar_l != "—"]):
            musl_rows.append(
                f"| **{label}** | {deb_l or '—'} | {rpm_l or '—'} | {run_l or '—'} | {tar_l} |"
            )

    musl_table = "\n".join(musl_rows)
    sha_link = L("SHA256SUMS.txt", "**`SHA256SUMS.txt`**") or "`SHA256SUMS.txt`"
    installer_link = L("install-unimount.sh", "**`install-unimount.sh`**")

    ico_mac = f'<img src="{raw_base}/docs/icons/macos.svg" width="16" height="16" align="absmiddle" alt="macOS" />'
    ico_win = f'<img src="{raw_base}/docs/icons/windows.svg" width="16" height="16" align="absmiddle" alt="Windows" />'
    ico_lin = f'<img src="{raw_base}/docs/icons/linux.svg" width="16" height="16" align="absmiddle" alt="Linux" />'
    ico_bsd = f'<img src="{raw_base}/docs/icons/bsd.svg" width="16" height="16" align="absmiddle" alt="BSD" />'
    ico_mac_lg = f'<img src="{raw_base}/docs/icons/macos.svg" width="20" height="20" align="absmiddle" alt="macOS" />'
    ico_win_lg = f'<img src="{raw_base}/docs/icons/windows.svg" width="20" height="20" align="absmiddle" alt="Windows" />'
    ico_lin_lg = f'<img src="{raw_base}/docs/icons/linux.svg" width="20" height="20" align="absmiddle" alt="Linux" />'
    ico_bsd_lg = f'<img src="{raw_base}/docs/icons/bsd.svg" width="20" height="20" align="absmiddle" alt="BSD" />'

    return f"""<div align="center">

<img src="{raw_base}/app/ui/logo_dark.png" alt="UniMount Logo" width="116" />

# UniMount {tag} — Universal Multi-OS Release

**Universal Partition Mounter · Kernel 0-Bit Write-Blocker · Unified Crypto Unlocker · Zero-Copy Disk Images & CoW Overlays · 60s Multi-Boot Safety Guard**

[![Version](https://img.shields.io/badge/Release-{tag}-0ea5e9?style=for-the-badge&logo=github)](https://github.com/{repo}/releases/tag/{tag})
[![macOS](https://img.shields.io/badge/macOS-Big%20Sur%2011%20%E2%86%92%2027-111827?style=for-the-badge&logo=apple&logoColor=white)](#desktop--workstation-downloads)
[![Windows](https://img.shields.io/badge/Windows-XP%20SP3%20%E2%86%92%2011-0078D4?style=for-the-badge&logo=windows&logoColor=white)](#desktop--workstation-downloads)
[![Linux](https://img.shields.io/badge/Linux-Kernel%203.10%20%E2%86%92%207.x-FCC624?style=for-the-badge&logo=linux&logoColor=black)](#linux-universal-3264-bit-static-musl-core--embedded-web-ui)
[![BSD Family](https://img.shields.io/badge/BSD%20Family-FreeBSD%20%C2%B7%20NetBSD%20%C2%B7%20OpenBSD%20%C2%B7%20DragonFly-AB2B28?style=for-the-badge&logo=freebsd&logoColor=white)](#bsd-family--native-rust--pure-c11-ultra-legacy-edition)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](https://github.com/{repo}/blob/main/LICENSE)

<br/>

<img src="{raw_base}/docs/screenshots/SS1-Unimount.png" alt="UniMount Control Center Preview" width="840" />

</div>

---

## Desktop & Workstation Downloads

> **Pick your operating system and architecture below** — direct links to verified CI binaries & native installers.

| Platform | Architecture / Edition | Primary Installer | Portable / Universal Packages | Notes |
| :--- | :--- | :--- | :--- | :--- |
| {ico_mac} **macOS** | Apple Silicon (`arm64`) & Intel/AMD (`x86_64`) | {mac_primary} | {mac_cli} | Big Sur 11 → macOS 27 · Native Rust Universal2, Tauri v2 GUI, CLI/TUI, Web UI, LaunchDaemon, macFUSE + `ntfs-3g` + `fuse2fs` + `fuse-ufs` |
| {ico_win} **Windows 10 / 11** | `x86_64` (64-bit Modern) | {win_x64_modern} | {win_whpx or '—'} | Strict Non-WSL · Native Rust Tauri v2 + SYSTEM Service + WinFsp/WinBtrfs |
| {ico_win} **Windows 10 / 11** | `x86` (32-bit Modern) | {win_x86_modern} | — | Enterprise WiX MSI + CLI + PowerShell Completions |
| {ico_win} **Windows Classic** | `x64` (XP SP3 → Win 11) | {win_x64_classic} | — | Zero WebView2 / Zero `.NET` native Win32 C++ Classic Edition |
| {ico_win} **Windows Classic** | `x86` (XP SP3 → Win 11, 32-bit) | {win_x86_classic} | — | Runs on legacy 32-bit Windows XP / Vista / 7 / 8 / 10 / 11 |
| {ico_lin} **Linux Desktop** | `x86_64` (Debian / Ubuntu / Kali / Mint) | {lin_x64_deb} | {lin_x64_univ} | Tier 1: Static `musl` Core + Tauri v2 GUI + Setup Wizard + Embedded Web UI |
| {ico_lin} **Linux Desktop** | `x86_64` (Fedora / RHEL / openSUSE) | {lin_x64_rpm} | {installer_link or '—'} | Includes systemd + SysVinit + Polkit + udev + shell completions |
| {ico_lin} **Linux Distros** | `x86_64` (Arch / Void / Alpine) | {lin_x64_distros} | — | Native `.pkg.tar.zst`, `.xbps` (runit), and `.apk` (musl + OpenRC) |
| {ico_bsd} **FreeBSD** | `x86_64` (FreeBSD 12 → 15.x) | {bsd_freebsd_pkg} | {bsd_freebsd_port} | Tier 1 Native Rust Core (`unimountd` + `unimount` CLI/TUI) + WebKit2GTK 4.1 Native Desktop GUI + `rc.d`/`devd` + 1-Click `apfs-fuse` + Thunar 4.20 RW/RO Emblems |
| {ico_bsd} **BSD Family Legacy** | FreeBSD · NetBSD · OpenBSD · DragonFly | {bsd_legacy_pkg} | {bsd_installer or '—'} | Tier 3 Pure C++11 POSIX Core (`unimount-legacy`) for ultra-legacy & non-Rust BSD hosts + Universal POSIX Installer |

---

## {ico_lin_lg} Linux Universal 32/64-Bit Static `musl` Core + Embedded Web UI

> **Zero `glibc` · Zero WebKit2GTK · Zero GTK3** — statically linked Rust `musl` binaries (`unimount` + `unimountd`) with a built-in **4-tab `ratatui` TUI** (`unimount tui`) and **Embedded Modern Web Control Center** (`unimount web` on `http://127.0.0.1:19845/ui/`). Runs on **Kernel 3.10 / 4.x → 7.x**, legacy 32-bit distros (Debian 9+, Ubuntu 16.04+, CentOS 7, Devuan, antiX, Alpine, Raspberry Pi), and headless SSH servers!

| Architecture | Debian / Ubuntu / Devuan | Fedora / RHEL / CentOS 7 | Universal Self-Extractor | Portable Archive |
| :--- | :--- | :--- | :--- | :--- |
{musl_table}

---

## {ico_bsd_lg} BSD Family — Native Rust + Pure C++11 Ultra-Legacy Edition

> **First-class native BSD support** across **FreeBSD (12 → 15.x)**, **NetBSD**, **OpenBSD**, and **DragonFly BSD** — featuring a 3-Tier architecture: Tier 1 Native Desktop (`unimount-gui` via GTK3 + WebKit2GTK 4.1 or pure GTK3), Tier 2 Headless/SSH Rust Core (`unimountd` + 4-tab `ratatui` TUI + Embedded Web Control Center), and Tier 3 Pure C++11 `unimount-legacy` for ultra-legacy & non-Rust BSD platforms!

| BSD Tier / Target | Supported OS Family | Package / Bundle | Service & Desktop Integration |
| :--- | :--- | :--- | :--- |
| **Tier 1 · Native Desktop & Workstation** | FreeBSD 12 → 15.x (`x86_64`) | {bsd_freebsd_pkg} &nbsp;·&nbsp; {bsd_freebsd_port} | `unimount-gui` (WebKit2GTK 4.1 native window), `rc.d/unimountd`, `devd/unimount.conf`, Thunar 4.20 native RW/RO emblems + Places sync |
| **Tier 2 · Multi-BSD Rust Core (CLI / TUI / Web)** | FreeBSD · NetBSD · OpenBSD · DragonFly BSD | {bsd_installer or '—'} | `getpeereid` UDS daemon, `rc.d` / `rcctl` services, 4-tab `ratatui` TUI (`unimount tui`), Embedded Web UI (`unimount web`) |
| **Tier 3 · Ultra-Legacy Pure C++11** | Legacy & Non-Rust BSDs (32/64-bit POSIX) | {bsd_legacy_pkg} | Zero-Rust, zero-WebKit standalone `unimount-legacy` POSIX CLI (`clang++`/`g++` C++11) |

---

## Quick Install Commands

<details open>
<summary>{ico_lin} <b>Linux (Debian/Ubuntu/Kali · Fedora/RHEL · Arch · Alpine · Void · Flatpak · Universal .run)</b></summary>

```bash
# Debian / Ubuntu / Kali / Mint (Modern 64-Bit Desktop)
sudo apt install ./unimount_{ver}_amd64.deb

# Debian / Devuan / antiX / Legacy 32-bit or Headless Server (Zero-GLIBC Static Core + Web UI)
sudo dpkg -i unimount-core_{ver}_amd64.deb   # or _i386.deb / _arm64.deb / _armhf.deb

# Fedora / RHEL / Rocky / CentOS / openSUSE
sudo dnf install ./unimount-{ver}-1.x86_64.rpm

# Arch Linux / Manjaro / CachyOS
sudo pacman -U ./unimount-{ver}-1-x86_64.pkg.tar.zst

# Alpine Linux (native musl + OpenRC)
sudo apk add --allow-untrusted ./unimount-{ver}-r0.apk ./unimount-cli-{ver}-r0.apk ./unimount-openrc-{ver}-r0.apk

# Void Linux (runit)
sudo xbps-install --repository=. unimount

# Flatpak (Sandboxed Desktop)
flatpak install --user ./UniMount-{ver}-linux-x86_64.flatpak

# Universal POSIX Self-Extracting Installer (any distro, zero bash/glibc needed)
chmod +x UniMount-{ver}-linux-x86_64.run && sudo ./UniMount-{ver}-linux-x86_64.run
```

</details>

<details>
<summary>{ico_bsd} <b>BSD Family (FreeBSD · NetBSD · OpenBSD · DragonFly BSD)</b></summary>

```sh
# FreeBSD Native Package (12 → 15.x, includes unimountd, unimount CLI/TUI, unimount-gui, rc.d & devd)
sudo pkg add ./unimount-{ver}-freebsd-x86_64.pkg
sudo sysrc unimountd_enable="YES"
sudo service unimountd start

# Portable FreeBSD Bundle (.tar.xz)
sudo tar -xJf unimount-{ver}-freebsd-x86_64.tar.xz -C /
sudo service unimountd onestart

# Universal POSIX BSD Installer (FreeBSD / NetBSD / OpenBSD / DragonFly BSD)
chmod +x install-unimount-bsd.sh && sudo ./install-unimount-bsd.sh

# Launch Native Desktop GUI, 4-Tab Keyboard TUI, or Embedded Web Control Center
unimount-gui          # Native GTK3 + WebKit2GTK 4.1 desktop window
unimount tui          # 4-Tab interactive terminal UI
unimount status       # CLI partition & engine overview

# Tier-3 Ultra-Legacy Pure C++11 (non-Rust BSDs)
tar -xJf unimount-legacy-{ver}-freebsd-x86_64.tar.xz
./unimount-legacy status
```

</details>

<details>
<summary>{ico_win} <b>Windows</b> &nbsp;&amp;&nbsp; {ico_mac} <b>macOS</b></summary>

```powershell
# Windows 10/11 Silent Enterprise MSI Install
msiexec /i UniMount-{ver}-win-x64.msi /qn
```

```bash
# macOS Universal2 PKG Install (Big Sur 11 → macOS 27, Apple Silicon & Intel/AMD)
sudo installer -pkg UniMount-{ver}-macos-universal.pkg -target /

# macOS Homebrew Cask (Desktop GUI + CLI) & Formula (Headless CLI + Daemon)
brew tap mosyan/unimount https://github.com/mosyan/UniMount
brew install --cask mosyan/unimount/unimount-rust
# or CLI/Daemon only:
brew install mosyan/unimount/unimount-rust
```

</details>

---

## What's Included in {tag}

### {ico_mac_lg} macOS Native Rust Edition v2.0 (Universal2 `arm64` + `x86_64`, Big Sur 11 → macOS 27)
- **5-Crate Native Rust Workspace & Split-Entitlement Darwin Helpers:** `unimount-core` (26 modules), `unimount-daemon` (Root LaunchDaemon + UDS + HTTP/Web Control Center), `unimount-cli` (with 4-tab `ratatui` TUI & shell completions), `unimount-app` (Tauri v2 Native GUI `unimount-gui`), `unimount-setup` (4-step Wizard), plus `unimount-da-guard` (DiskArbitration) & `unimount-vm-helper` (Virtualization.framework).
- **Universal Disk Image & Archive Mounting + Genuine Volatile RAM-Overlay:** Full support for `.zip`, `.rar`, `.7z`, `.tar*`, `.gz`, `.xz`, `.bz2`, `.zst`, `.cpio`, `.cab`, `.deb`, `.xar`, `.ova`, `.ipsw`, `.aar`/`.yaa`, `.iso`, `.dmg`, `.img`, `.qcow2`, `.vmdk`, `.vdi`, `.vhdx`, `.e01`, `.aff`, `.erofs`, `.wim`, `.chd`, `.simg`, with non-root Finder readability (`chown` to desktop user) and genuine 256 MiB volatile `ram://` RAM-Overlay + APFS Copy-on-Write (`clonefile`) 0-bit SHA-256 overlays.
- **macOS-Exclusive Forensic, Multi-Boot & Hardware Capabilities:** `libproc` open-file lock inspector, APFS Snapshot & Time Machine Time-Travel, Boot Camp / Hackintosh OpenCore EFI Guard, macOS Virtualization.framework Linux Micro-VM Bridge, Mach-O/SIP/macFUSE/FSKit probe, Keychain-backed BitLocker/LUKS/VeraCrypt/FileVault unlock, and bundled offline `vendor/` FUSE drivers (`ntfs-3g`, `ext4fuse`, `fuse-ufs`).

### {ico_lin_lg} Linux Native 2-Tier Architecture & 27 Linux-Exclusive Capabilities
- **2-Tier, 1-Codebase Rust Architecture:** Tier 1 Modern 64-bit Tauri v2 Desktop + Tier 2 Universal 32/64-bit Zero-GLIBC Static `musl` Core (`x86_64`, `aarch64`, `i686`, `armv7`) with Embedded Modern Web UI (`unimount web`) and init-agnostic services (**systemd**, **OpenRC**, **runit**, **SysVinit**).
- **Multi-Boot OS Rescue & Safe Storage:** 1-Click **OS Rescue & Chroot** (`unimount rescue` + GUI `Launch Root Chroot Terminal`), **LVM2** auto-discovery/activation (`vgchange -ay`), **Btrfs Subvolumes + Snapper/Timeshift Time-Travel** (Mount R/O & Clone), Cross-Distro **`swsusp` Hibernate Guard**, and **Safe `/etc/fstab` Generator** (`nofail,x-systemd.device-timeout=5s`, optional `x-systemd.automount` for external drives & SSHFS NAS, verified via `findmnt --verify`).
- **Desktop, Gaming & Hardware Power:** Kernel 5.12+ non-destructive **`idmap`** cross-distro ownership (UID 1000 ↔ 1001 without `chown`), **SELinux `container_file_t`** auto-labeling, **Steam & Proton NTFS Game Library Guard** (`compatdata` symlink), **Flatpak Permission Bridge**, safe SSD **`fstrim`**, **USB 2.0 480 Mbps Bottleneck Detector**, and **LUKS2 TPM2 / FIDO2 (YubiKey)** hardware-token unlock.
- **Deep Filesystems & Containers:** **OpenZFS Native Encryption & Boot Environment Inspector** (`canmount=noauto`, stdin `zfs load-key`), **Docker/Podman/OCI Layer Inspector** (strict R/O), **Android Sparse (`.simg`)**, and **Live ISO / SquashFS / Physical Partition RAM CoW Overlay** (`overlayfs` + `tmpfs` with `BLKROSET=1`).
- **Digital Forensics & Disaster Recovery:** Pure-Rust streaming **Chain-of-Custody Dual Hasher (`BLAKE3` + `SHA-256`)** enforcing `BLKROGET == 1`, **Forensic `mdadm` Software RAID R/O Reassembler** (zero resync), **GNU `ddrescue` Bad-Sector Cloning** + live `BLKROSET` mount, and real-time **`/dev/kmsg` Kernel Storage Panic Watcher**.
- **Homelab, Virtualization & Power-User UX:** Unified **SSHFS / NBD / iSCSI / Ceph RBD** remote storage, **1-Click QEMU/KVM `virtiofsd` Bridge**, built-in **4-tab `ratatui` Keyboard TUI** (`unimount tui`), **Waybar / Hyprland JSON** (`unimount status --waybar`), **sub-2ms Starship / Powerlevel10k / tmux Prompt** (`unimount prompt`), and **Interactive Hotplug Desktop Notifier** (`unimount notify-watch`: Mount R/W, Forensic R/O, CoW Sandbox).

### {ico_bsd_lg} BSD Family Native 3-Tier Edition (FreeBSD · NetBSD · OpenBSD · DragonFly BSD)
- **3-Crate Native BSD Rust Workspace (`bsd/`) + Tier-3 Pure C++11 (`bsd-legacy/`):** `unimount-core` (multi-BSD block discovery for FreeBSD GEOM/`gpart`/`fstyp -l`, NetBSD `dkctl` wedges, OpenBSD `disklabel`/DUID, DragonFly BSD), `unimount-daemon` (privileged `getpeereid` Unix Domain Socket + Embedded Web Control Center with persistent `/var/run/unimount/web.session`), `unimount-cli` (with 4-tab `ratatui` TUI), plus standalone pure-C++11 `unimount-legacy` for ultra-legacy and non-Rust BSDs.
- **Native FreeBSD Desktop Window & Thunar 4.20 Integration:** Tier-1 Luxury Native Desktop Window (`unimount-bsd-webview.c` via GTK3 + WebKit2GTK 4.1) and zero-WebKit native GTK3 fallback (`unimount-bsd-gtk.c`), real GPT partition labels (`MACINTOSH`, `WINDOWS 11`, `HAIKU OS`, `KALI LINUX`, `FREEBSD`), automatic `~/.config/gtk-3.0/bookmarks` Places sync, custom UniMount RW/RO disk icons, and native **Thunar 4.20 `metadata::emblems`** (`emblem-unimount-rw` emerald / `emblem-unimount-ro` amber) + folder highlight colors.
- **FreeBSD 1-Click `apfs-fuse` Source Port & Raw-GEOM Safety:** Built-in 1-Click `apfs-fuse` installer in **Engines & Drivers** that automatically patches upstream `sgan81/apfs-fuse` for FreeBSD (`<sys/endian.h>`, `DIOCGMEDIASIZE`/`DIOCGSECTORSIZE`, FUSE3, and automatic sector-aligned `pread()` so raw `/dev/ada*` APFS partitions mount cleanly without `EINVAL`).
- **4-Way UFS2 CRC32C Parity & Zero-`lsof` Lock Inspector:** Identical UFS2 superblock CRC32C verifier (`ufs2.rs` 4-way parity gate across macOS, Linux, Windows, and BSD), native BSD `fstat` open-file lock inspector (zero `lsof` dependency), `rc.d`/`rcctl`/`devd` service integration, dual forensic hasher (`BLAKE3` + `SHA-256`), and host-OS root partition guard.

### {ico_mac_lg} macOS & {ico_win_lg} Windows Full Cross-OS Parity
- **Multi-Engine Cross-OS Filesystems:** NTFS, EXT2/3/4, Btrfs, XFS, F2FS, Apple APFS & HFS+, FreeBSD UFS2, Haiku BeFS, OpenZFS, exFAT, FAT32.
- **Unified Crypto & Virtual Disks:** BitLocker, LUKS/LUKS2, VeraCrypt, Apple FileVault; zero-copy `.iso`/`.img`/`.qcow2`/`.vmdk`/`.vdi`/`.vhdx`/`.dmg` + Copy-on-Write Overlays.
- **Hardened Multi-Boot Safety:** 60s Pre-Shutdown & Sleep Guard, Write-Ahead Crash Sentinel, 15s RW `syncfs` Watchdog, Strict 0-Bit Write-Blocker, and Host-OS Partition Protection.

---

## Checksum Verification

Verify your download integrity against {sha_link}{f" and {sha_bsd_link}" if sha_bsd_link else ""}:

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt --ignore-missing

# FreeBSD / BSD Family
sha256 -c SHA256SUMS-bsd.txt

# Windows PowerShell
Get-FileHash .\\UniMount-{ver}-win-x64.msi -Algorithm SHA256
```

---

<div align="center">

<sub>Engineered & Maintained by <a href="https://github.com/mosyan/UniMount">@mosyan/UniMount</a> · <a href="https://mosyans.web.id">mosyans.web.id</a> · Built with Rust, Tauri v2, and Zero Compromises</sub>

</div>
"""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="mosyan/UniMount")
    ap.add_argument("--tag", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--assets-dir", default="")
    ap.add_argument("--extra-assets", default="")
    args = ap.parse_args()

    available: set[str] = set()
    if args.assets_dir and os.path.isdir(args.assets_dir):
        for p in Path(args.assets_dir).iterdir():
            if p.is_file():
                available.add(p.name)
    if args.extra_assets:
        for item in args.extra_assets.split(","):
            name = item.strip()
            if name:
                available.add(name)

    print(generate_markdown(args.repo, args.tag, args.version, available))


if __name__ == "__main__":
    main()
