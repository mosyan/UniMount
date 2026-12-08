# 📘 Buku Saku Resmi `unimount` CLI (Field Manual)

> **UniMount Official CLI (`unimount` v1.0.0)** — Universal Partition Mounter, Forensic 0-Bit Write-Blocker, Encrypted Drive Unlocker, Disk Doctor & Virtual Image Engine untuk macOS.
>
> **Author:** Mosyans ([mosyans.web.id](https://mosyans.web.id)) · **GUI Parity:** 100%

---

## 📑 Daftar Isi

1. [Instalasi & Quick Start](#-1-instalasi--quick-start)
2. [10-Command Cheat Sheet](#-2-10-command-cheat-sheet-sysadmin--devops)
3. [Global Flags & Exit Codes (CI/CD Ready)](#-3-global-flags--exit-codes-cicd-ready)
4. [Manajemen Partisi (`ls`, `status`, `info`, `mount`, `unmount`, `open`)](#-4-manajemen-partisi)
5. [Forensic 0-Bit Write-Blocker (`write-blocker`)](#-5-forensic-0-bit-write-blocker)
6. [Smart Disk Doctor & Anti-Gagal Eject (`doctor`, `repair`, `locks`, `kill-eject`)](#-6-smart-disk-doctor--anti-gagal-eject)
7. [Encrypted Drives (`unlock`: BitLocker, LUKS2, VeraCrypt)](#-7-encrypted-drives-bitlocker-luks2-veracrypt)
8. [Images & Archives (`image mount`, `unmount`, `ls`, `engines`)](#-8-images--archives-qcow2-vmdk-iso-squashfs-zip-e01)
9. [Per-UUID Rules, Custom Icons & Guard (`rule`, `guard`)](#-9-per-uuid-rules-custom-icons--guard)
10. [Automasi DevOps (`--json` + `jq`)](#-10-automasi-devops---json--jq)
11. [Shell Completions & Man Page](#-11-shell-completions--man-page)
12. [Troubleshooting](#-12-troubleshooting)

---

## 🚀 1. Instalasi & Quick Start

### Opsi A: Homebrew Tap (Direkomendasikan)

```zsh
# Tambahkan official tap
brew tap mosyan/unimount

# Install macOS Native Rust Universal2 CLI + Daemon (Direkomendasikan)
brew install unimount-rust
brew install --cask unimount-rust

# Atau install Legacy v1.0 Ruby Edition:
brew install unimount
brew install --cask unimount
```

### Opsi B: Local Installer (Dari Source Repo)

```zsh
# Install symlink ke /usr/local/bin/unimount, man page, & zsh completion
./scripts/install-cli.sh

# Jika /usr/local/bin butuh hak akses root:
sudo ./scripts/install-cli.sh
```

### Opsi C: Tanpa Install Global (Langsung dari App Bundle)

```zsh
/Applications/UniMount.app/Contents/Resources/bin/unimount ls
```

### Setup Root Daemon & Drivers (Pertama Kali)

Jika Root LaunchDaemon (`unimountd`) atau driver macFUSE/NTFS-3G belum terpasang:

```zsh
unimount setup
```

---

## ⚡ 2. 10-Command Cheat Sheet (Sysadmin & DevOps)

| Perintah | Fungsi |
| :--- | :--- |
| `unimount ls` | Tampilkan semua partisi non-APFS, status mount, mode RW/RO, & UUID |
| `unimount mount disk0s4` | Mount partisi berdasarkan BSD name, label, atau GPT UUID |
| `unimount mount WINDOWS_11 --ro` | Mount langsung dalam mode Read-Only |
| `unimount unmount disk0s4` | Eject aman partisi |
| `unimount write-blocker disk0s4 on` | Aktifkan **Forensic 0-Bit Write-Blocker** (Strict Read-Only) |
| `unimount doctor disk0s4` | Cek kesehatan & dirty bit / Fast Startup Windows |
| `unimount repair disk0s4` | Perbaiki dirty bit (`ntfsfix` / `fsck.ext4`) |
| `unimount locks disk0s4` | Lihat proses (`lsof`) yang mengunci drive saat gagal eject |
| `unimount kill-eject disk0s4` | Hentikan proses pengunci & lakukan safe eject |
| `unimount unlock disk2s1` | Buka partisi terenkripsi BitLocker / LUKS2 / VeraCrypt |

---

## 🛠 3. Global Flags & Exit Codes (CI/CD Ready)

### Global Flags

Dapat diletakkan di mana saja pada argumen perintah:

- `--json` : Keluarkan output JSON murni (kompatibel dengan `jq`, Python, Terraform, Ansible).
- `--quiet` / `-q` : Hanya tampilkan error (ideal untuk cron job / scripts).
- `--no-color` : Matikan ANSI color codes (otomatis aktif jika `NO_COLOR` di-set atau stdout bukan TTY).

### POSIX Exit Codes

| Exit Code | Konstanta | Arti |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | Operasi berhasil sepenuhnya |
| `1` | `EXIT_ERROR` | Operasi gagal / general runtime error |
| `2` | `EXIT_INVALID_ARGS` | Argumen atau subcommand tidak valid |
| `3` | `EXIT_LOCKED` | Drive sedang terkunci oleh proses (`lsof` blocker) atau butuh unlock |
| `4` | `EXIT_WRITE_BLOCKED` | Operasi ditolak karena Write-Blocker aktif |
| `5` | `EXIT_MISSING_ENG` | Engine/binary yang dibutuhkan tidak tersedia |

---

## 💾 4. Manajemen Partisi

Semua perintah yang menerima `<target>` mendukung:
- **BSD Device Name**: `disk0s4` atau `/dev/disk0s4`
- **Volume Label / Custom Name**: `WINDOWS_11`, `KALI_LINUX`, `FREEBSD`
- **Mount Point**: `/Volumes/WINDOWS_11`
- **GPT UUID**: `EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`

```zsh
# List semua partisi beserta status & engine
unimount ls
unimount status --json

# Detail lengkap partisi (UUID, filesystem, flags, engine, custom rule)
unimount info disk0s4

# Mount partisi (default mengikuti policy / RW)
unimount mount disk0s4
unimount mount disk0s4 --rw
unimount mount disk0s4 --ro

# Unmount partisi
unimount unmount disk0s4
unimount eject WINDOWS_11        # alias untuk unmount

# Mount / Unmount semua partisi yang memenuhi policy
unimount mount-all
unimount unmount-all

# Buka mount point di macOS Finder
unimount open disk0s4
```

---

## 🛡 5. Forensic 0-Bit Write-Blocker

Digunakan untuk **Digital Forensics** maupun pencegahan salah hapus data pada partisi OS lain (Windows/Linux/FreeBSD). Saat aktif, partisi di-mount ulang dengan `rdonly` dan `noatime` pada level kernel/FUSE serta dikunci agar tidak bisa diubah 1 bit pun.

```zsh
# Cek status write-blocker pada partisi
unimount write-blocker disk0s9 status

# Aktifkan Strict Read-Only Write-Blocker
unimount write-blocker disk0s9 on

# Matikan Write-Blocker (kembali ke Read-Write normal)
unimount write-blocker disk0s9 off
```

> [!TIP]
> Status Write-Blocker tersimpan per-UUID di konfigurasi UniMount, sehingga meskipun drive dicabut dan dicolok ulang, proteksi Strict Read-Only tetap terjaga.

---

## 🩺 6. Smart Disk Doctor & Anti-Gagal Eject

### Smart Disk Doctor (`doctor` / `health` & `repair`)

Mengatasi masalah klasik seperti Windows **Fast Startup / Hibernation Dirty Bit** pada NTFS atau filesystem ext4 yang kotor sebelum mount RW.

```zsh
# Diagnosa kesehatan filesystem & dirty bit
unimount doctor disk0s4
unimount health disk0s4          # alias

# Jalankan perbaikan aman (ntfsfix / fsck.ext4)
unimount repair disk0s4
```

### Anti-Gagal Eject (`locks` & `kill-eject`)

Saat macOS menolak eject dengan error *"Disk is in use"* (sering disebabkan `mds`, `Finder`, `Code`, atau terminal yang masih `cd` di `/Volumes/...`):

```zsh
# Lihat daftar PID, nama proses, dan user yang mengunci drive
unimount locks disk0s4

# Hentikan proses pengunci & langsung lakukan safe eject
unimount kill-eject disk0s4
```

---

## 🔐 7. Encrypted Drives (BitLocker, LUKS2, VeraCrypt)

Membuka volume terenkripsi secara aman. Jika `--password` tidak diberikan, `unimount` menggunakan input terminal tersembunyi (`noecho`) sehingga password tidak muncul di layar maupun shell history.

```zsh
# Prompt password interaktif (aman, tidak masuk zsh history)
unimount unlock disk2s1

# Tentukan tipe eksplisit & mode Read-Only
unimount unlock disk2s1 --type luks2 --ro
unimount unlock disk2s1 --type bitlocker
unimount unlock disk2s1 --type veracrypt

# Non-interaktif (misal dari secret manager / environment)
unimount unlock disk2s1 --password "$SECRET_PASS"
```

---

## 📦 8. Images & Archives

Mount file image virtual machine, disk forensics, maupun arsip terkompresi langsung ke `/Volumes/` tanpa ekstrak manual:

- **VM Disks**: `.qcow2`, `.vmdk`, `.vdi`, `.vpc`, `.raw`, `.img`
- **Optical & Linux RootFS**: `.iso`, `.squashfs`, `.erofs`
- **Forensic Images**: `.e01` (EnCase)
- **Archives**: `.zip`, `.tar.gz`, `.tgz`, `.tar.zst`, `.7z`, `.rar`

```zsh
# Cek ketersediaan engine image (qemu-nbd, archivemount, squashfuse, ewfmount)
unimount image engines

# Mount image atau arsip
unimount image mount ~/Downloads/kali-linux.iso
unimount image mount ~/VMs/disk.qcow2 --ro
unimount image mount ~/Evidence/case01.e01 --ro

# Lihat daftar image yang sedang ter-mount
unimount image ls

# Unmount image berdasarkan path atau mount point
unimount image unmount ~/Downloads/kali-linux.iso
```

---

## ⚙ 9. Per-UUID Rules, Custom Icons & Guard

### Per-UUID Rules (`rule`)

Atur policy permanen untuk tiap partisi berdasarkan GPT UUID:

```zsh
# Tampilkan semua custom rules yang tersimpan
unimount rule ls

# Set auto-mount policy (rw | ro | ask | ignore)
unimount rule set disk0s4 --policy rw
unimount rule set disk0s4 --policy ro --label "Windows 11" --icon windows

# Sembunyikan partisi sistem/recovery (EFI, MSR, Recovery)
unimount rule set disk0s1 --ignore on

# Aktifkan proteksi anti-macOS junk (.DS_Store, .Spotlight-V100, .Trashes)
unimount rule set disk0s4 --junk on --fsck on
```

Nilai `--icon` yang didukung meliputi: `windows`, `linux`, `freebsd`, `haiku`, `macos`, `drive`, `encrypted`.

### Global Guard (`guard`)

```zsh
# Lihat status global guard
unimount guard

# Aktifkan/matikan auto-mount saat boot, safe-unmount saat shutdown, & anti-junk global
unimount guard --boot on --shutdown on --junk on
```

---

## 🤖 10. Automasi DevOps (`--json` + `jq`)

Semua data status dapat diparsing langsung oleh script CI/CD, Ansible, atau monitoring:

```zsh
# Ambil daftar semua BSD name partisi yang sedang ter-mount
unimount status --json | jq -r '.partitions[] | select(.mounted == true) | .bsd_name'

# Cari semua partisi NTFS beserta mount point-nya
unimount status --json | jq -r '.partitions[] | select(.fs_type == "ntfs") | "\(.bsd_name) -> \(.mount_point // "unmounted")"'

# Cek apakah Root Daemon berjalan sebagai root (UID 0)
unimount status --json | jq '.engines.daemon.running_as_root'

# Cek log daemon terbaru dalam format JSON
unimount logs --tail 20 --json
# Atau live-tail log daemon:
unimount logs -f --tail 50
```

---

## 🧩 11. Shell Completions & Man Page

Cetak script completion langsung dari CLI:

```zsh
# Zsh (tambahkan ke ~/.zshrc atau fpath)
unimount completions zsh > "${fpath[1]}/_unimount"

# Bash
unimount completions bash > /usr/local/etc/bash_completion.d/unimount

# Fish
unimount completions fish > ~/.config/fish/completions/unimount.fish
```

Buka manual UNIX bawaan:

```zsh
man unimount
```

---

## 🩹 12. Troubleshooting

1. **Daemon offline (`Root Daemon offline`)**:
   - CLI tetap memiliki fallback ke `daemon/unimountd.rb`, namun operasi mount kernel/FUSE tetap membutuhkan hak `root` (`sudo unimount ...`) atau Root LaunchDaemon yang aktif.
   - Jalankan `unimount engines` untuk memastikan `daemon` berstatus `READY`.
   - Jika belum terpasang, jalankan `unimount setup`.
2. **Gagal Eject (`Disk is in use`)**:
   - Jalankan `unimount locks <target>` untuk melihat PID pengunci, lalu `unimount kill-eject <target>`.
3. **NTFS hanya bisa Read-Only setelah dari Windows**:
   - Windows meninggalkan hibernation/Fast Startup dirty bit. Jalankan `unimount doctor <target>` lalu `unimount repair <target>`.
4. **Command `unimount` not found setelah install**:
   - Pastikan `/usr/local/bin` (atau `/opt/homebrew/bin` pada Apple Silicon Homebrew) ada di `$PATH`, atau jalankan `./scripts/install-cli.sh`.

---

## 🚀 13. Fitur Level-Up (CoW Overlay, Inspector, Convert, Benchmark & Symlink Pin)

```zsh
# Mount image dengan Temporary Writable Overlay (Copy-on-Write)
unimount image mount ~/VMs/ubuntu.img --overlay
# Unmount & hapus semua perubahan sementara (file asli 100% utuh)
unimount image unmount ubuntu.img --discard
# Atau simpan perubahan overlay ke file asli
unimount image unmount ubuntu.img --commit

# Intip tabel partisi & metadata di dalam image sebelum di-mount
unimount image inspect ~/Downloads/chromeos.img

# Quick Convert antar format (.vmdk / .qcow2 / .raw / .vdi / .iso)
unimount image convert ~/VMs/disk.vmdk --to qcow2 -o ~/VMs/disk.qcow2

# Quick I/O Speed Benchmark per drive (Sequential Read/Write MB/s)
unimount bench disk0s7

# Ganti Mount Profile (normal | forensic | minimalist)
unimount profile
unimount profile forensic

# Pasang Symlink Pin di luar /Volumes/
unimount rule set disk0s7 --symlink ~/mnt/kali

# Ekspor Debug Bundle (.zip) untuk laporan bug / diagnosa
unimount debug-bundle
```
