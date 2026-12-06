#!/usr/bin/env bash
# Build standalone `.flatpak` bundle via flatpak-builder
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
FP_DIR="${REPO_ROOT}/linux/packaging/flatpak"
OUT_DIR="${REPO_ROOT}/linux/packaging/out"
WORK="${REPO_ROOT}/linux/packaging/work/flatpak"
mkdir -p "${OUT_DIR}" "${WORK}"

if ! command -v flatpak-builder >/dev/null 2>&1; then
  echo "[FLATPAK] flatpak-builder not installed; run in CI or install flatpak-builder + org.gnome.Sdk//47." >&2
  exit 1
fi

flatpak-builder --user --force-clean --repo="${WORK}/repo" "${WORK}/build" "${FP_DIR}/com.mosyans.UniMount.yml"
flatpak build-bundle "${WORK}/repo" "${OUT_DIR}/UniMount-${VERSION}-linux-${ARCH}.flatpak" com.mosyans.UniMount
echo "[FLATPAK] Built ${OUT_DIR}/UniMount-${VERSION}-linux-${ARCH}.flatpak"
