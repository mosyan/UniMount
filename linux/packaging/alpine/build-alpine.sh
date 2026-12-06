#!/usr/bin/env bash
# Build Alpine Linux `.apk` (native musl + OpenRC) via abuild or alpine:latest container
set -euo pipefail

VERSION="${1:-1.0.0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
OUT_DIR="${REPO_ROOT}/linux/packaging/out"
mkdir -p "${OUT_DIR}"

if command -v abuild >/dev/null 2>&1; then
  WORK="${REPO_ROOT}/linux/packaging/work/alpine"
  rm -rf "${WORK}" && mkdir -p "${WORK}"
  cp "${REPO_ROOT}/linux/packaging/alpine/APKBUILD" "${WORK}/APKBUILD"
  sed -i "s|^pkgver=.*|pkgver=${VERSION}|" "${WORK}/APKBUILD"
  ABUILD_FLAGS="-r"
  if [[ "${CI:-}" == "true" || "${ABUILD_NO_DEPS:-0}" == "1" ]]; then
    ABUILD_FLAGS="-d"
  fi
  (cd "${WORK}" && (find "${HOME}" -maxdepth 3 -name '*.rsa.pub' 2>/dev/null | grep -q . || abuild-keygen -a -n) && UNIMOUNT_REPO_ROOT="${REPO_ROOT}" REPODEST="${OUT_DIR}" abuild ${ABUILD_FLAGS})
  echo "[ALPINE] Built .apk packages in ${OUT_DIR}"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker run --rm -v "${REPO_ROOT}:/src" alpine:latest sh -c "
    apk add alpine-sdk bash cargo rust pkgconf util-linux webkit2gtk-4.1-dev gtk+3.0-dev libayatana-appindicator-dev librsvg-dev openssl-dev &&
    adduser -D builder && addgroup builder abuild &&
    su - builder -c 'abuild-keygen -a -n' &&
    find /home/builder -maxdepth 3 -name '*.rsa.pub' -exec cp {} /etc/apk/keys/ \; &&
    su - builder -c 'ABUILD_NO_DEPS=1 bash /src/linux/packaging/alpine/build-alpine.sh ${VERSION}'
  "
else
  echo "[ALPINE] Neither abuild nor running Docker daemon found; build inside Alpine container or GitHub Actions." >&2
  exit 1
fi
