#!/usr/bin/env bash
# UniMount Linux Native Master Build & Multi-Format Packaging Orchestrator
# Builds Rust release binaries + generates available native packages + SHA256SUMS-linux.txt
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"
SKIP_TESTS="${SKIP_TESTS:-0}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/linux"
OUT_DIR="${LINUX_DIR}/packaging/out"
mkdir -p "${OUT_DIR}"

export PATH="${HOME}/.cargo/bin:${PATH}"

echo "================================================================"
echo " UniMount Linux Native Build v${VERSION} (${ARCH})"
echo "================================================================"

if [[ "${SKIP_TESTS}" != "1" ]]; then
  echo "[1/5] Running Rust workspace unit tests..."
  cargo test --workspace --manifest-path "${LINUX_DIR}/Cargo.toml"
fi

echo "[2/5] Building release binaries (unimount, unimountd, unimount-gui, unimount-setup)..."
cargo build --release --workspace --manifest-path "${LINUX_DIR}/Cargo.toml"

BIN_DIR="${LINUX_DIR}/target/release"
echo "[3/5] Running CLI smoke tests..."
"${BIN_DIR}/unimountd" --version
"${BIN_DIR}/unimount" version --json >/dev/null
"${BIN_DIR}/unimount" about --json >/dev/null
"${BIN_DIR}/unimount" completions bash >/dev/null
"${BIN_DIR}/unimount" completions zsh >/dev/null
"${BIN_DIR}/unimount" completions fish >/dev/null
set +e
"${BIN_DIR}/unimount" unknown-cmd-check >/dev/null 2>&1
EC=$?
set -e
if [[ "${EC}" -ne 2 ]]; then
  echo "ERROR: Expected exit code 2 on unknown command, got ${EC}" >&2
  exit 1
fi

echo "[4/5] Building native Linux distribution packages..."
bash "${LINUX_DIR}/packaging/tarball/build-tarball.sh" "${VERSION}" "${ARCH}"
bash "${LINUX_DIR}/packaging/run/build-run.sh" "${VERSION}" "${ARCH}"

if command -v dpkg-deb >/dev/null 2>&1; then
  bash "${LINUX_DIR}/packaging/deb/build-deb.sh" "${VERSION}" "${ARCH}"
fi
if command -v rpmbuild >/dev/null 2>&1; then
  bash "${LINUX_DIR}/packaging/rpm/build-rpm.sh" "${VERSION}" "${ARCH}"
fi
if command -v makepkg >/dev/null 2>&1; then
  bash "${LINUX_DIR}/packaging/arch/build-arch.sh" "${VERSION}" "${ARCH}" || true
fi
if command -v appimagetool >/dev/null 2>&1; then
  bash "${LINUX_DIR}/packaging/appimage/build-appimage.sh" "${VERSION}" "${ARCH}" || true
fi
cp "${LINUX_DIR}/packaging/install-unimount.sh" "${OUT_DIR}/install-unimount.sh"
chmod +x "${OUT_DIR}/install-unimount.sh"

echo "[5/5] Generating SHA256SUMS-linux.txt..."
(
  cd "${OUT_DIR}"
  rm -f SHA256SUMS-linux.txt
  sha256sum ./* 2>/dev/null | sed 's| \./| |' > /tmp/SHA256SUMS-linux.txt || true
  mv /tmp/SHA256SUMS-linux.txt SHA256SUMS-linux.txt
)

echo "=== Build complete! Artifacts in ${OUT_DIR} ==="
ls -lh "${OUT_DIR}"
