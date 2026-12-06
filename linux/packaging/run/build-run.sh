#!/usr/bin/env bash
# Build Universal Self-Extracting `.run` Linux Installer (Strict POSIX sh stub!)
# Features:
#  - Runs on BusyBox/Alpine/CentOS 7/Debian/Ubuntu/Arch/Void without bash!
#  - Embedded SHA-256 payload integrity self-verification (--verify)
#  - Auto-detects desktop + WebKit2GTK availability -> launches 4-step GUI Wizard OR falls back
#    seamlessly to CLI installer + Embedded Modern Web Control Center (32/64-bit & Kernel 3.10/4.x+)!
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"
CORE_ONLY="${CORE_ONLY:-0}"
case "$ARCH" in
  i686|i386|x86|armv7*|armhf) CORE_ONLY=1 ;;
esac

SUFFIX=""
[[ "${CORE_ONLY}" -eq 1 ]] && SUFFIX="-static"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
OUT_DIR="${LINUX_DIR}/packaging/out"
STAGE_NAME="unimount-${VERSION}-linux-${ARCH}${SUFFIX}"
TAR_XZ="${OUT_DIR}/${STAGE_NAME}.tar.xz"
OUT_RUN="${OUT_DIR}/UniMount-${VERSION}-linux-${ARCH}${SUFFIX}.run"

if [[ ! -f "${TAR_XZ}" ]]; then
  CORE_ONLY="${CORE_ONLY}" bash "${LINUX_DIR}/packaging/tarball/build-tarball.sh" "${VERSION}" "${ARCH}"
fi

PAYLOAD_SHA="$(sha256sum "${TAR_XZ}" | awk '{print $1}')"

cat > "${OUT_RUN}" <<EOF
#!/bin/sh
# UniMount v${VERSION} (${ARCH}${SUFFIX}) Universal Self-Extracting Linux Installer (.run — POSIX sh)
# Supports GUI Wizard (auto on modern desktop / --gui) and CLI + Embedded Web UI (--cli / --verify / --uninstall)
set -eu

EXPECTED_SHA256="${PAYLOAD_SHA}"
STAGE_NAME="${STAGE_NAME}"
VERIFY_ONLY=0
for a in "\$@"; do
  if [ "\$a" = "--verify" ]; then VERIFY_ONLY=1; fi
done

ARCHIVE_LINE=\$(awk '/^__UNIMOUNT_ARCHIVE_BELOW__\$/ {print NR + 1; exit 0;}' "\$0")
TMP_DIR=\$(mktemp -d /tmp/unimount-run.XXXXXX)
trap 'rm -rf "\${TMP_DIR}"' EXIT INT TERM

tail -n +"\${ARCHIVE_LINE}" "\$0" > "\${TMP_DIR}/payload.tar.xz"
ACTUAL_SHA=\$(sha256sum "\${TMP_DIR}/payload.tar.xz" | awk '{print \$1}')
if [ "\${ACTUAL_SHA}" != "\${EXPECTED_SHA256}" ]; then
  echo "ERROR: Integrity check failed (expected \${EXPECTED_SHA256}, got \${ACTUAL_SHA})!" >&2
  exit 1
fi
echo "[VERIFY] Payload SHA-256 verified OK."
if [ "\${VERIFY_ONLY}" -eq 1 ]; then exit 0; fi

if command -v xz >/dev/null 2>&1; then
  xz -dc "\${TMP_DIR}/payload.tar.xz" | tar -xf - -C "\${TMP_DIR}"
else
  tar -xJf "\${TMP_DIR}/payload.tar.xz" -C "\${TMP_DIR}"
fi
rc=0
sh "\${TMP_DIR}/\${STAGE_NAME}/install.sh" "\$@" || rc=\$?
rm -rf "\${TMP_DIR}"
exit "\${rc}"
__UNIMOUNT_ARCHIVE_BELOW__
EOF

cat "${TAR_XZ}" >> "${OUT_RUN}"
chmod +x "${OUT_RUN}"
echo "[RUN] Built self-extracting installer: ${OUT_RUN}"
