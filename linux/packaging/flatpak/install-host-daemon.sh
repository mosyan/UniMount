#!/bin/sh
# Helper executed from Flatpak sandbox via `flatpak-spawn --host pkexec` to install
# the privileged host `unimountd` daemon (static musl binary — zero host glibc issues!).
# SECURITY: Computes SHA-256 of the read-only OSTree `/app/share/unimount/host/unimountd`
# inside the sandbox and verifies the host source binary matches before installing as root!
set -eu

if [ -n "${FLATPAK_ID:-}" ]; then
  EXPECTED_SHA="$(sha256sum /app/share/unimount/host/unimountd | awk '{print $1}')"
  USER_HOME="${HOME}"
  exec flatpak-spawn --host pkexec sh -c '
    USER_HOME="$1"
    EXPECTED_SHA="$2"
    DAEMON_SRC=""
    if [ -f "/var/lib/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd" ]; then
      DAEMON_SRC="/var/lib/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd"
    elif [ -f "${USER_HOME}/.local/share/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd" ]; then
      DAEMON_SRC="${USER_HOME}/.local/share/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd"
    else
      echo "ERROR: Could not locate Flatpak host unimountd binary." >&2
      exit 1
    fi
    ACTUAL_SHA="$(sha256sum "${DAEMON_SRC}" | awk "{print \$1}")"
    if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
      echo "SECURITY BLOCK: SHA-256 mismatch on ${DAEMON_SRC} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
      exit 1
    fi
    install -Dm755 "${DAEMON_SRC}" /usr/local/bin/unimountd
    cat > /etc/systemd/system/unimountd.service <<"UNIT"
[Unit]
Description=UniMount Linux Native Privileged Mount & Multi-Boot Protection Daemon
After=local-fs.target dbus.service
Before=shutdown.target reboot.target halt.target poweroff.target

[Service]
Type=simple
ExecStart=/usr/local/bin/unimountd --daemon
Restart=on-failure
RestartSec=3
KillMode=process
KillSignal=SIGTERM
TimeoutStopSec=60
RuntimeDirectory=unimount
RuntimeDirectoryMode=0755
StateDirectory=unimount
StateDirectoryMode=0755
# Note: ProtectClock / ProtectKernelLogs are intentionally omitted because systemd
# creates a private slave mount namespace for them, preventing host mount propagation
# under /run/media/<user>/ and blocking /dev/kmsg storage panic monitoring.
ProtectHostname=yes
LockPersonality=yes
RestrictRealtime=yes

[Install]
WantedBy=multi-user.target
UNIT
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload
      systemctl enable --now unimountd.service
      systemctl try-restart unimountd.service || true
    else
      echo "Installed /usr/local/bin/unimountd. Start with: sudo /usr/local/bin/unimountd --daemon"
    fi
  ' _ "${USER_HOME}" "${EXPECTED_SHA}"
else
  echo "Run inside Flatpak: flatpak run --command=unimount-install-host-daemon com.mosyans.UniMount"
fi
