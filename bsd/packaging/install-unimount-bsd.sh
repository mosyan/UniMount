#!/bin/sh
# Universal POSIX Installer for UniMount BSD Family
# Compatible with FreeBSD (9-15+), GhostBSD, NomadBSD, NetBSD (7-10+), OpenBSD (6-7+), DragonFly BSD

set -eu

OS_NAME="$(uname -s)"
PREFIX="/usr/local"
RC_DIR="/usr/local/etc/rc.d"
CFG_DIR="/usr/local/etc/unimount"

case "${OS_NAME}" in
    NetBSD)
        PREFIX="/usr/pkg"
        RC_DIR="/etc/rc.d"
        CFG_DIR="/usr/pkg/etc/unimount"
        ;;
    OpenBSD)
        PREFIX="/usr/local"
        RC_DIR="/etc/rc.d"
        CFG_DIR="/etc/unimount"
        ;;
esac

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root (e.g. doas sh $0 or sudo sh $0)." >&2
    exit 1
fi

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN_DIR="${SRC_DIR}/target/release"

if [ ! -x "${BIN_DIR}/unimountd" ] || [ ! -x "${BIN_DIR}/unimount" ]; then
    echo "Release binaries not found in ${BIN_DIR}. Run bsd/packaging/build-bsd.sh first." >&2
    exit 1
fi

mkdir -p "${PREFIX}/bin" "${PREFIX}/sbin" "${RC_DIR}" "${CFG_DIR}" /var/run/unimount /var/db/unimount
cp "${BIN_DIR}/unimount" "${PREFIX}/bin/unimount"
cp "${BIN_DIR}/unimountd" "${PREFIX}/sbin/unimountd"
[ -x "${BIN_DIR}/unimount-gui" ] && cp "${BIN_DIR}/unimount-gui" "${PREFIX}/bin/unimount-gui"
chmod 755 "${PREFIX}/bin/unimount" "${PREFIX}/sbin/unimountd"

case "${OS_NAME}" in
    OpenBSD)
        cp "${SRC_DIR}/system/openbsd/rc.d/unimountd" "${RC_DIR}/unimountd"
        chmod 755 "${RC_DIR}/unimountd"
        echo "Installed for OpenBSD. Enable with: rcctl enable unimountd && rcctl start unimountd"
        ;;
    NetBSD)
        cp "${SRC_DIR}/system/netbsd/rc.d/unimountd" "${RC_DIR}/unimountd"
        chmod 755 "${RC_DIR}/unimountd"
        echo "Installed for NetBSD. Add unimountd=YES to /etc/rc.conf and run /etc/rc.d/unimountd start"
        ;;
    *)
        cp "${SRC_DIR}/system/freebsd/rc.d/unimountd" "${RC_DIR}/unimountd"
        chmod 755 "${RC_DIR}/unimountd"
        mkdir -p "${PREFIX}/etc/devd"
        cp "${SRC_DIR}/system/freebsd/devd/unimount.conf" "${PREFIX}/etc/devd/unimount.conf"
        echo "Installed for ${OS_NAME}. Enable with: sysrc unimountd_enable=YES && service unimountd start"
        ;;
esac
