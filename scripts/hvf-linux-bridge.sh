#!/bin/zsh
set -e

# =============================================================================
# UniMount by Mosyans — Micro-Linux HVF Bridge (QEMU + Hypervisor.framework)
# Handles Linux LUKS/LUKS2 (cryptsetup), BitLocker, Btrfs, XFS, and F2FS.
# =============================================================================

ACTION="${1:-status}"
DEVICE="${2:-}"
MOUNT_POINT="${3:-}"
FORMAT="${4:-}"
MODE="${5:-rw}"

QEMU_BIN="$(command -v qemu-system-x86_64 || true)"
HV_READY="$(/usr/sbin/sysctl -n kern.hv_support 2>/dev/null || echo 0)"
BRIDGE_DIR="/Library/Application Support/UniMount/hvf-vm"

if [ "$ACTION" = "status" ]; then
    echo "HVF_HARDWARE=$HV_READY"
    echo "QEMU_BIN=${QEMU_BIN:-missing}"
    echo "VM_ASSETS=$([ -d "$BRIDGE_DIR" ] && echo ready || echo missing)"
    exit 0
fi

if [ -z "$QEMU_BIN" ]; then
    echo "Micro-Linux HVF Bridge membutuhkan qemu-system-x86_64 terpasang di PATH." >&2
    exit 1
fi

if [ ! -f "$BRIDGE_DIR/vmlinuz" ] || [ ! -f "$BRIDGE_DIR/initramfs.cpio.gz" ]; then
    echo "Kernel/initramfs Micro-Linux HVF belum tersedia di $BRIDGE_DIR." >&2
    exit 1
fi

mkdir -p "$MOUNT_POINT"
exec "$QEMU_BIN" \
    -machine q35,accel=hvf \
    -cpu host \
    -m 512M \
    -nographic \
    -kernel "$BRIDGE_DIR/vmlinuz" \
    -initrd "$BRIDGE_DIR/initramfs.cpio.gz" \
    -append "console=ttyS0 quiet unimount_action=$ACTION unimount_fs=$FORMAT unimount_mode=$MODE" \
    -drive "file=$DEVICE,format=raw,if=virtio"
