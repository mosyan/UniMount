#!/usr/bin/env bash
# Helper executed from Flatpak sandbox via `flatpak-spawn --host pkexec` to install
# the privileged host `unimountd` daemon so sandboxed Flatpak GUI/CLI gets full kernel mount access.
set -euo pipefail

if [[ -n "${FLATPAK_ID:-}" ]]; then
  exec flatpak-spawn --host pkexec bash -c "
    install -Dm755 /var/lib/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd /usr/local/bin/unimountd 2>/dev/null ||
    install -Dm755 \"\${HOME}/.local/share/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd\" /usr/local/bin/unimountd
    cat > /etc/systemd/system/unimountd.service <<'UNIT'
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
StateDirectory=unimount

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload && systemctl enable --now unimountd.service
  "
else
  echo "Run inside Flatpak: flatpak run --command=unimount-install-host-daemon com.mosyans.UniMount"
fi
