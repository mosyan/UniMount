#!/bin/zsh
set -e

PKG_URL="https://github.com/openzfsonosx/openzfs-fork/releases/download/zfs-macOS-2.4.1p1/OpenZFSonOsX-2.4.1p1-Monterey-12.pkg"
TMP_PKG="/tmp/OpenZFS-Monterey-12.pkg"

echo "Mengunduh OpenZFS on OS X (Monterey x86_64)..."
curl -sL "$PKG_URL" -o "$TMP_PKG"
/usr/sbin/installer -pkg "$TMP_PKG" -target /
rm -f "$TMP_PKG"
echo "OpenZFS on OS X berhasil dipasang!"
