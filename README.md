# UniMount by Mosyans

**UniMount by Mosyans** adalah aplikasi native macOS (**Menu Bar + Control Center UI**) beserta Privileged System Daemon (`unimountd`) untuk mengelola partisi & drive lintas-OS (**NTFS, EXT2/3/4, ZFS, Btrfs, Haiku BFS/BeFS, XFS, F2FS, UFS, exFAT/FAT32**) secara otomatis dan aman pada macOS Monterey `12.7.6` (`x86_64`).

## Fitur Utama
- **Auto-Mount Read-Write Permanen Saat Startup:** Berjalan di level `LaunchDaemon` (`root`) sejak sistem menyala berdasarkan **GPT Partition UUID**.
- **Smart Volume Naming (GParted Auto-Sync):** Otomatis memberi nama mount point di `/Volumes/` mengikuti **Partition Name / Filesystem Label** (misal setelah di-rename via **GParted**), dengan fallback unik (`NTFS_disk0s3`, `NTFS_disk0s4`, `EXT4_disk0s5`) jika nama partisi masih kosong.
- **Safe Auto-Unmount Sebelum Restart / Shut Down / Power Off:** Menangkap sinyal shutdown sistem (`SIGTERM` dengan `AbandonProcessGroup = true` & `ExitTimeOut = 45s`) serta `NSWorkspace.willPowerOffNotification` untuk menjalankan `/bin/sync`, melepas mount point, menjalankan `zpool export` (untuk ZFS), dan memastikan *journal* tertutup bersih sebelum mesin mati.
- **4-Engine Multi-Filesystem Architecture:**
  1. **Direct FUSE Engine (`macFUSE` + `ntfs-3g` + `fuse2fs`):** Untuk **NTFS** & **EXT2/3/4** (Read-Write).
  2. **OpenZFS Kernel Engine (`OpenZFS on OS X`):** Untuk **ZFS Pools** (`zpool import` / `export`).
  3. **Micro-Linux HVF Bridge (`QEMU -accel hvf`):** On-demand bridge menggunakan Apple `Hypervisor.framework` (`kern.hv_support: 1`) untuk **Btrfs**, **XFS**, **F2FS**, **Haiku BFS/BeFS**, dan **UFS**.
  4. **Native DiskArbitration Engine:** Untuk **exFAT**, **FAT32**, **HFS+**, dan **APFS**.

## Struktur Project
Lihat detail lengkap pada [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md).
