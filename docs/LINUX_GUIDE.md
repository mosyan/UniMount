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

## Linux-Exclusive Features (Phases E–J)

UniMount Linux Native includes **27 Linux-exclusive capabilities** tailored for multi-boot power users, forensics investigators, gamers, and homelab/sysadmin workflows — available across the Tauri v2 GUI, Embedded Web UI (`/ui/`), interactive keyboard TUI (`unimount tui`), and CLI (`unimount`):

### 1. Multi-Boot Rescue, Storage & Safe `/etc/fstab` (Phase E)
- **1-Click OS Rescue & Chroot Mount:** `sudo unimount rescue <partition> [--no-chroot | --cleanup]` — automatically reads the target distro's `/etc/fstab`, mounts root + `/boot` + `/boot/efi`, bind-mounts `/dev`, `/dev/pts`, `/proc`, `/sys`, `/run`, and `/sys/firmware/efi/efivars`, drops into an interactive rescue shell, and cleanly reverse-unmounts on exit.
- **LVM2 Auto-Activation & Discovery:** `unimount lvm list` and `sudo unimount lvm activate [vg_name]` (`vgchange -ay`).
- **Btrfs Subvolumes, Snapper & Timeshift Time-Travel:** `unimount btrfs list <part>`, `unimount btrfs mount <part> <subvol> --ro`, `unimount btrfs clone <part> <snapshot> <new_name>` — parses Snapper `info.xml` and Timeshift layouts.
- **Safe `/etc/fstab` Generator & Rollback:** `sudo unimount fstab sync [--dry-run] [--lazy]` and `sudo unimount fstab rollback` — injects `nofail,x-systemd.device-timeout=5s` (plus optional `x-systemd.automount,x-systemd.idle-timeout=60`), validates with `findmnt --verify --tab-file` BEFORE modifying `/etc/fstab`, and keeps `/etc/fstab.unimount.bak`.
- **Cross-Partition Linux Hibernate (`swsusp`) Guard:** Automatically scans inactive swap partitions for `S1SUSPEND`/`S2SUSPEND`/`ULSUSPEND` signatures and blocks unsafe R/W mounts of sibling hibernated Linux OS partitions.

### 2. Desktop, Gaming, Hardware & Security (Phase F)
- **ID-Mapped Mounts (Kernel 5.12+ — No `chown`):** Per-partition `idmap_current_user` toggle applies `X-mount.idmap=b:0:<uid>:1` so foreign Linux drives open seamlessly as your current desktop user without altering on-disk ownership.
- **SELinux Context Support:** Per-partition `selinux_container_context` toggle injects `context="system_u:object_r:container_file_t:s0"` on Enforcing Fedora/RHEL hosts.
- **Steam & Proton NTFS Game Library Guard:** `unimount gaming steam-ntfs <part>` — applies `uid`/`gid`/`exec` mount options and safely symlinks `steamapps/compatdata` to `~/.local/share/Steam/steamapps/compatdata` to prevent Proton Wine prefix crashes on NTFS.
- **Flatpak Permission Bridge:** `unimount flatpak-bridge <mount_point> [--app <app_id>]` (`flatpak override --user --filesystem=<mp>`).
- **Safe SSD TRIM:** `unimount fstrim <part>` (`fstrim -v` only on RW, non-write-blocked SSD mounts).
- **USB 2.0 Bottleneck Detector:** Automatically inspects `/sys/block/*/device` USB link speed and warns when high-speed drives are plugged into a 480 Mbps USB 2.0 port.
- **LUKS2 Hardware Token Unlock (TPM2 & FIDO2/YubiKey):** Auto-detects enrolled `systemd-tpm2` and `systemd-fido2` tokens (`unimount unlock <part> --tpm2 | --fido2 | --token-only`).

### 3. Advanced Filesystems, Containers & Specialized Images (Phase G)
- **OpenZFS Native Encryption & Boot Environment Inspector:** `unimount zfs list` and `unimount zfs unlock <dataset> [--ro]` (`zfs load-key` via stdin + zeroize, parent-before-child `canmount=noauto` mounting).
- **Docker / Podman OCI Container Layer Inspector (Strict R/O):** `unimount oci list` and `unimount oci mount <layer_or_tarball>` — inspects `/var/lib/docker/overlay2`, `/var/lib/containers/storage/overlay`, or OCI/Docker `.tar` archives strictly Read-Only.
- **Android Sparse Image (`.simg`) & Live ISO / SquashFS RAM-Overlay:** Automatic `0xED26FF3A` magic detection (`simg2img`) plus `unimount image mount <file.iso|squashfs> --ram-overlay` stacking read-only `lowerdir` with a volatile `tmpfs` `upperdir`/`workdir` via kernel `overlayfs`.

### 4. Forensics & Disaster Recovery (Phase H)
- **Chain-of-Custody Streaming Dual Hasher (BLAKE3 + SHA-256):** `unimount hash <device_or_file> [--save-report] [--allow-unlocked]` — pure-Rust streaming `SHA-256` + `BLAKE3` with kernel `BLKROGET == 1` write-blocker enforcement and atomic JSON report output.
- **Forensic `mdadm` Software RAID R/O Reassembler:** `unimount raid list`, `sudo unimount raid assemble-ro`, `sudo unimount raid stop <md_dev>`.
- **Bad-Sector Drive Cloning (`ddrescue`):** `unimount clone <part> <output.img> [--auto-mount-ro]` and `unimount clone-jobs`.
- **Real-Time Kernel `/dev/kmsg` Panic Watcher:** `unimount alerts` — continuously monitors `/dev/kmsg` for `I/O error`, `EXT4-fs error`, `BTRFS error`, `XFS corruption`, and USB disconnects, surfacing instant banners in the GUI/Web UI/TUI/Waybar.

### 5. Homelab, Remote Storage & Virtualization (Phase I)
- **Unified Remote Storage (`SSHFS`, `NBD`, `iSCSI`, `Ceph RBD`):**
  - `unimount remote list` / `unimount remote sshfs user@host:/path [--key ~/.ssh/id_ed25519] [--ro]`
  - `unimount remote nbd <host> [--port 10809] [--export <name>] [--ro]` / `unimount remote unmount <id>`
  - `unimount iscsi discover <portal>` / `login <portal> <iqn>` / `logout <iqn>`
  - `unimount rbd map <pool/image> [--ro]` / `unimount rbd unmap <dev_or_spec>`
- **1-Click QEMU/KVM `virtiofs` Bridge:** `unimount virtiofs start <part> [--tag <name>]` / `list` / `stop <tag>` — spawns `virtiofsd` over a `0660` Unix socket and prints copy-ready QEMU CLI args and libvirt XML snippets.

### 6. Linux Power-User UX: TUI, Waybar, Starship & Hotplug Notifier (Phase J)
- **Interactive Keyboard TUI (SSH / TTY / Hyprland / i3):**
  ```bash
  unimount tui
  ```
- **Waybar / Hyprland / Sway Custom Module (`~/.config/waybar/config`):**
  ```json
  "custom/unimount": {
    "exec": "unimount status --waybar",
    "return-type": "json",
    "interval": 5,
    "on-click": "unimount web"
  }
  ```
- **Sub-2ms Starship / Powerlevel10k / tmux Prompt Indicator:**
  Reads `/run/unimount/prompt.state` directly from tmpfs RAM in `< 2 ms` (zero daemon roundtrip):
  ```toml
  # ~/.config/starship.toml
  [custom.unimount]
  command = "unimount prompt"
  when = "test -f /run/unimount/prompt.state"
  style = "bold cyan"
  ```
  For tmux status-right: `#(unimount prompt --format tmux)`
- **Interactive Desktop Hotplug Notifier (Hyprland / Sway / i3 / XFCE):**
  ```bash
  unimount notify-watch
  ```
  Watches `udevadm monitor` for USB/external partitions and fires interactive `notify-send` action buttons (`Mount R/W`, `Mount R/O`, `Write-Block`).

### 7. Cross-OS Multi-Boot Safety Hardening, 1-Click Engines & Kernel-Grade Parity (Phase L)
- **OpenZFS Isolated `altroot` + `-N` + `cachefile=none` & `zpool checkpoint`:** Foreign FreeBSD/Linux ZFS pools (`zroot`/`rpool`) are ALWAYS imported strictly under `/run/unimount/zfs/<pool>` with `-N -o cachefile=none`, preventing mount collisions with live Host OS `/` and `/etc/zfs/zpool.cache`, alongside 1-click `zpool checkpoint` (`create` / `discard` / `rewind`) and degraded rescue (`-f -F -X -m -o readonly=on`).
- **Fail-Closed NTFS Fast Startup, HFS+ Journal & Unlocked Crypto Guards:** Even on kernel `ntfs3`-only hosts without `ntfs-3g.probe`, pure-Rust `$Volume` MFT & `hiberfil.sys` scanning fails closed to Safe-RO; HFS+ volume header journal/unmounted bits are inspected pre-mount; and unlocked BitLocker/LUKS2/VeraCrypt mappers pass through the exact same NTFS/HFS+/UFS2/swsusp/`norecovery` safety guards as unencrypted partitions.
- **Dynamic Host `udev`/`udisks2` Auto-Mount Guard & In-Daemon Netlink Hotplug:** Volatile `/run/udev/rules.d/99-unimount-guard.rules` + native `NETLINK_KOBJECT_UEVENT` socket (250 ms USB4/TB4 debouncer) prevents GNOME/KDE/XFCE `udisks2` from racing UniMount or replaying journals on newly attached disks in Forensic Write-Blocker Mode.
- **Universal 7-Package-Manager 1-Click Engines + MIT Source Builders:** `unimount install-engine <name>` (and Engines tab cards) supports `apt-get`, `dnf`, `yum`, `pacman`, `zypper`, `apk`, and `xbps-install` across `ntfs`, `hfs`, `bindfs`, `zfs`, `crypto`, `qemu`, `forensics` (`ddrescue`/`smartmontools`/`ewfmount`/`affuse`), `images`, `remote`, and `linux_fs` — plus 1-Click MIT source builders (`build-apfs-fuse-linux.sh`, `build-fuse-ufs2-ng-linux.sh`, and cloud-init `NoCloud`-provisioned `build-freebsd-bridge.sh`) keeping Linux release packages 100% MIT-clean.
- **Automatic Non-Destructive `bindfs` UID/GID Mapping Fallback:** Transparently falls back to `bindfs` over `/run/unimount/backing/<dev>` when kernel `X-mount.idmap` is unavailable (Kernel < 5.12, `util-linux < 2.39`, F2FS, etc.).
- **Kernel-Grade Sandboxing & Multi-Boot Utilities:**
  - `SECCOMP_MODE_STRICT` + `PR_SET_NO_NEW_PRIVS` forked magic-bytes header inspector (26+ formats including CAB, CPIO, XAR, AR/DEB, LZ4, UDF, raw APFS `NXSB`, raw HFS+, and 511B VHD footer).
  - **Partition Table Time-Machine:** `unimount ptable <backup <disk> | ls | restore <file> <disk>>` (`sfdisk` + `sgdisk` atomic snapshots).
  - **UEFI Multi-Boot `BootNext` Switcher:** `unimount efi [ls | next <BootXXXX>]` (one-shot `efibootmgr -n`).
  - **Real-Time Foreign-OS Mutation Audit (`fanotify`):** `unimount mutation-audit [clear]` (500-event ring buffer tracking host PID/process writes to mounted Windows/macOS/FreeBSD partitions).
  - **Desktop Keyring (`secret-tool`), Zero-Reboot SCSI Rescan (`unimount scsi-rescan`), Software USB Port Reset (`unimount usb-reset <dev>`), & 4Kn Loopback (`losetup --sector-size 4096`).**
- **Native Linux Desktop Presentation:** Desktop-user D-Bus GVFS `gio set`, bundled MIT RW/RO/CoW SVG icons & emblems, GTK3 Places bookmarks auto-sync (`~/.config/gtk-3.0/bookmarks`), persistent `/run/unimount/web.session`, corrupt `config.json.bak` auto-backup, and KDE Dolphin / Cinnamon Nemo right-click disk image actions.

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
