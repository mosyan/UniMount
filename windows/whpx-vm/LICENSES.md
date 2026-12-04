# Open-Source License Attribution — UniMount WHPX Micro-Linux Bridge

All components used by the UniMount QEMU WHPX Micro-Linux Bridge are **100% legal, open-source software** with **zero proprietary/redistributed Apple or commercial third-party drivers**.

| Component | Purpose | License | Source |
| :--- | :--- | :--- | :--- |
| **QEMU** (`qemu-system-x86_64`) | Hardware-accelerated Micro-VM via Windows Hypervisor Platform (`-accel whpx`) | **GPL-2.0** | https://www.qemu.org/ |
| **Linux Kernel (`linux-virt`)** | Mainline filesystem drivers (`hfsplus`, `ext4`, `btrfs`, `xfs`, `f2fs`, `ufs`, `befs`, `dm-crypt`) | **GPL-2.0-only** | https://kernel.org/ |
| **Alpine Linux (`busybox`, `apk`)** | Minimal initramfs userspace | **MIT / GPL-2.0** | https://alpinelinux.org/ |
| **`apfs-fuse`** | Open-source Read-Only Apple APFS & FileVault FUSE driver | **GPL-3.0** | https://github.com/sgan81/apfs-fuse |
| **`linux-apfs-rw`** *(optional module)* | Open-source Read-Write Apple APFS Linux kernel module | **GPL-2.0** | https://github.com/eafer/linux-apfs-rw |
| **`cryptsetup`** | Linux LUKS / LUKS2 volume decryption | **GPL-2.0+** | https://gitlab.com/cryptsetup/cryptsetup |
| **Samba (`smbd`)** | Authenticated loopback SMB2/SMB3 volume export to Windows Explorer | **GPL-3.0+** | https://www.samba.org/ |
| **WinFsp** *(optional host engine)* | Native Windows User-Mode Filesystem Framework | **GPL-3.0 (with FLOSS exception)** | https://winfsp.dev/ |

## Policy on Proprietary / Commercial Drivers
UniMount **never bundles, distributes, or modifies** proprietary drivers such as Apple Boot Camp (`AppleHFS.sys`), Paragon APFS/HFS+ for Windows, or Mediafour MacDrive. If a user has independently purchased or legally installed those drivers on their Windows system, UniMount detects and integrates with them transparently.

