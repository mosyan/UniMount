#!/usr/bin/env bash
# UniMount Linux Native Master Build & Multi-Format Packaging Orchestrator
# 2-Tier 1-Codebase Builder:
#  - Compiles zero-glibc static `musl` core (`unimount`, `unimountd` + Embedded Web UI)
#    for host arch AND 32-bit `i686-unknown-linux-musl` (when installed via rustup)
#  - Compiles Modern 64-bit Tauri v2 GUI (`unimount-gui`, `unimount-setup`)
#  - Generates split `.deb`, `.rpm`, `.tar.gz`, `.tar.xz`, `.run`, `.sh`, `.AppImage`, `.pkg.tar.zst` + SHA256SUMS
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"
SKIP_TESTS="${SKIP_TESTS:-0}"
OFFLINE_FLAG=""
[[ "${CARGO_OFFLINE:-0}" == "1" ]] && OFFLINE_FLAG="--offline"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
OUT_DIR="${LINUX_DIR}/packaging/out"
mkdir -p "${OUT_DIR}"

export PATH="${HOME}/.cargo/bin:${PATH}"

case "$ARCH" in
  x86_64|amd64) HOST_MUSL="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) HOST_MUSL="aarch64-unknown-linux-musl" ;;
  i686|i386) HOST_MUSL="i686-unknown-linux-musl" ;;
  armv7*|armhf) HOST_MUSL="armv7-unknown-linux-musleabihf" ;;
  *) HOST_MUSL="" ;;
esac

echo "================================================================"
echo " UniMount Linux Native 2-Tier Build v${VERSION} (${ARCH})"
echo "================================================================"

if [[ "${SKIP_TESTS}" != "1" ]]; then
  echo "[1/6] Running Rust workspace unit tests..."
  cargo test ${OFFLINE_FLAG} --workspace --manifest-path "${LINUX_DIR}/Cargo.toml"
fi

echo "[2/6] Building zero-glibc static musl core (unimount + unimountd + Embedded Web UI)..."
CORE_BIN_DIR="${LINUX_DIR}/target/release"
if [[ -n "${HOST_MUSL}" ]] && rustup target list --installed 2>/dev/null | grep -qx "${HOST_MUSL}"; then
  cargo build ${OFFLINE_FLAG} --release --target "${HOST_MUSL}" -p unimount-cli -p unimount-daemon --manifest-path "${LINUX_DIR}/Cargo.toml"
  CORE_BIN_DIR="${LINUX_DIR}/target/${HOST_MUSL}/release"
  echo "  -> Static musl core ready: ${CORE_BIN_DIR}"
fi

echo "[3/6] Building release workspace binaries (Tauri v2 GUI + Setup Wizard)..."
cargo build ${OFFLINE_FLAG} --release --workspace --manifest-path "${LINUX_DIR}/Cargo.toml"

echo "[4/6] Running CLI smoke tests..."
"${CORE_BIN_DIR}/unimountd" --version
"${CORE_BIN_DIR}/unimount" version --json >/dev/null
"${CORE_BIN_DIR}/unimount" about --json >/dev/null
"${CORE_BIN_DIR}/unimount" completions bash >/dev/null
"${CORE_BIN_DIR}/unimount" completions zsh >/dev/null
"${CORE_BIN_DIR}/unimount" completions fish >/dev/null
set +e
"${CORE_BIN_DIR}/unimount" unknown-cmd-check >/dev/null 2>&1
EC=$?
set -e
if [[ "${EC}" -ne 2 ]]; then
  echo "ERROR: Expected exit code 2 on unknown command, got ${EC}" >&2
  exit 1
fi

echo "[5/6] Building native Linux distribution packages (Modern + Core/Legacy)..."
bash "${LINUX_DIR}/packaging/tarball/build-tarball.sh" "${VERSION}" "${ARCH}" "${CORE_BIN_DIR}"
CORE_ONLY=1 bash "${LINUX_DIR}/packaging/tarball/build-tarball.sh" "${VERSION}" "${ARCH}" "${CORE_BIN_DIR}"
bash "${LINUX_DIR}/packaging/run/build-run.sh" "${VERSION}" "${ARCH}"
CORE_ONLY=1 bash "${LINUX_DIR}/packaging/run/build-run.sh" "${VERSION}" "${ARCH}"

if command -v dpkg-deb >/dev/null 2>&1; then
  bash "${LINUX_DIR}/packaging/deb/build-deb.sh" "${VERSION}" "${ARCH}" "${CORE_BIN_DIR}"
fi
if command -v rpmbuild >/dev/null 2>&1; then
  bash "${LINUX_DIR}/packaging/rpm/build-rpm.sh" "${VERSION}" "${ARCH}" "${CORE_BIN_DIR}"
fi
if command -v makepkg >/dev/null 2>&1; then
  bash "${LINUX_DIR}/packaging/arch/build-arch.sh" "${VERSION}" "${ARCH}" || true
fi
if command -v appimagetool >/dev/null 2>&1; then
  bash "${LINUX_DIR}/packaging/appimage/build-appimage.sh" "${VERSION}" "${ARCH}" "${CORE_BIN_DIR}" || true
fi

# Bonus: If 32-bit i686-unknown-linux-musl target is installed on x86_64 host, package 32-bit Legacy artifacts too!
if [[ "${ARCH}" == "x86_64" ]] && rustup target list --installed 2>/dev/null | grep -qx "i686-unknown-linux-musl"; then
  echo "  -> Building 32-bit i686 static musl Legacy Edition packages..."
  cargo build ${OFFLINE_FLAG} --release --target i686-unknown-linux-musl -p unimount-cli -p unimount-daemon --manifest-path "${LINUX_DIR}/Cargo.toml"
  I686_BIN="${LINUX_DIR}/target/i686-unknown-linux-musl/release"
  CORE_ONLY=1 bash "${LINUX_DIR}/packaging/tarball/build-tarball.sh" "${VERSION}" "i686" "${I686_BIN}"
  CORE_ONLY=1 bash "${LINUX_DIR}/packaging/run/build-run.sh" "${VERSION}" "i686"
  if command -v dpkg-deb >/dev/null 2>&1; then
    bash "${LINUX_DIR}/packaging/deb/build-deb.sh" "${VERSION}" "i386" "${I686_BIN}" "/nonexistent"
  fi
  if command -v rpmbuild >/dev/null 2>&1; then
    bash "${LINUX_DIR}/packaging/rpm/build-rpm.sh" "${VERSION}" "i686" "${I686_BIN}" "/nonexistent"
  fi
fi

cp "${LINUX_DIR}/packaging/install-unimount.sh" "${OUT_DIR}/install-unimount.sh"
chmod +x "${OUT_DIR}/install-unimount.sh"

echo "[6/6] Generating SHA256SUMS-linux.txt..."
(
  cd "${OUT_DIR}"
  rm -f SHA256SUMS-linux.txt
  TMP_SUM="$(mktemp)"
  sha256sum ./* 2>/dev/null | sed 's| \./| |' > "${TMP_SUM}" || true
  mv "${TMP_SUM}" SHA256SUMS-linux.txt
)

echo "=== Build complete! Artifacts in ${OUT_DIR} ==="
ls -lh "${OUT_DIR}"
