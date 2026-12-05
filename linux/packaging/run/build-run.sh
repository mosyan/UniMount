#!/usr/bin/env bash
# Build Universal Self-Extracting `.run` Linux Installer
# Features:
#  - Embedded SHA-256 payload integrity self-verification (--verify)
#  - Auto-detects desktop ($DISPLAY / $WAYLAND_DISPLAY) -> launches modern 4-step GUI Wizard (unimount-setup)
#  - Headless / terminal mode -> runs interactive/scriptable CLI installer (--cli, --prefix, --optional, --uninstall)
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
OUT_DIR="${LINUX_DIR}/packaging/out"
TAR_XZ="${OUT_DIR}/unimount-${VERSION}-linux-${ARCH}.tar.xz"
OUT_RUN="${OUT_DIR}/UniMount-${VERSION}-linux-${ARCH}.run"

if [[ ! -f "${TAR_XZ}" ]]; then
  bash "${LINUX_DIR}/packaging/tarball/build-tarball.sh" "${VERSION}" "${ARCH}"
fi

PAYLOAD_SHA="$(sha256sum "${TAR_XZ}" | awk '{print $1}')"

cat > "${OUT_RUN}" <<EOF
#!/usr/bin/env bash
# UniMount v${VERSION} (${ARCH}) Universal Self-Extracting Linux Installer (.run)
# Supports GUI Wizard (auto on desktop / --gui) and Headless CLI (--cli / --uninstall / --verify)
set -euo pipefail

EXPECTED_SHA256="${PAYLOAD_SHA}"
VERIFY_ONLY=0
PASS_ARGS=()
for a in "\$@"; do
  if [[ "\$a" == "--verify" ]]; then VERIFY_ONLY=1; else PASS_ARGS+=("\$a"); fi
done

ARCHIVE_LINE=\$(awk '/^__UNIMOUNT_ARCHIVE_BELOW__\$/ {print NR + 1; exit 0;}' "\$0")
TMP_DIR=\$(mktemp -d /tmp/unimount-run.XXXXXX)
trap 'rm -rf "\${TMP_DIR}"' EXIT

tail -n +"\${ARCHIVE_LINE}" "\$0" > "\${TMP_DIR}/payload.tar.xz"
ACTUAL_SHA=\$(sha256sum "\${TMP_DIR}/payload.tar.xz" | awk '{print \$1}')
if [[ "\${ACTUAL_SHA}" != "\${EXPECTED_SHA256}" ]]; then
  echo "ERROR: Integrity check failed (expected \${EXPECTED_SHA256}, got \${ACTUAL_SHA})!" >&2
  exit 1
fi
echo "[VERIFY] Payload SHA-256 verified OK."
if [[ "\${VERIFY_ONLY}" -eq 1 ]]; then exit 0; fi

tar -xJf "\${TMP_DIR}/payload.tar.xz" -C "\${TMP_DIR}"
STAGE_DIR=\$(find "\${TMP_DIR}" -mindepth 1 -maxdepth 1 -type d | head -n 1)
exec bash "\${STAGE_DIR}/install.sh" "\${PASS_ARGS[@]}"
exit 0
__UNIMOUNT_ARCHIVE_BELOW__
EOF

cat "${TAR_XZ}" >> "${OUT_RUN}"
chmod +x "${OUT_RUN}"
echo "[RUN] Built self-extracting installer: ${OUT_RUN}"
