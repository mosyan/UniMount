#!/bin/zsh
set -e

# =============================================================================
# UniMount CLI Installer (`install-cli.sh`)
# Installs `unimount` binary, shell completions, and `man unimount`
# =============================================================================

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

mkdir -p /usr/local/bin /usr/local/share/zsh/site-functions /usr/local/share/man/man1

chmod +x "$PROJECT_ROOT/bin/unimount"
ln -sfn "$PROJECT_ROOT/bin/unimount" /usr/local/bin/unimount
if [ "$(uname -m)" = "arm64" ] && [ -d /opt/homebrew/bin ]; then
  ln -sfn "$PROJECT_ROOT/bin/unimount" /opt/homebrew/bin/unimount
fi
ln -sfn "$PROJECT_ROOT/completions/_unimount" /usr/local/share/zsh/site-functions/_unimount
ln -sfn "$PROJECT_ROOT/docs/unimount.1" /usr/local/share/man/man1/unimount.1

echo "[OK] unimount CLI terpasang di /usr/local/bin/unimount"
echo "[OK] Zsh completion terpasang di /usr/local/share/zsh/site-functions/_unimount"
echo "[OK] Man page terpasang (jalankan: man unimount)"
