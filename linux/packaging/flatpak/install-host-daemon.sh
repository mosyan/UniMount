#!/bin/sh
# Helper executed from Flatpak sandbox via `flatpak-spawn --host pkexec` to install
# the privileged host `unimountd` daemon (static musl binary — zero host glibc issues!).
set -eu

if [ -n "${FLATPAK_ID:-}" ]; then
  USER_HOME="${HOME}"
  exec flatpak-spawn --host pkexec sh -c '
    USER_HOME="$1"
    DAEMON_SRC=""
    if [ -f "/var/lib/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd" ]; then
      DAEMON_SRC="/var/lib/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd"
    elif [ -f "${USER_HOME}/.local/share/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd" ]; then
      DAEMON_SRC="${USER_HOME}/.local/share/flatpak/app/com.mosyans.UniMount/current/active/files/share/unimount/host/unimountd"
    else
      echo "ERROR: Could not locate Flatpak host unimountd binary." >&2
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
StateDirectory=unimount

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload && systemctl enable --now unimountd.service
  ' _ "${USER_HOME}"
else
  echo "Run inside Flatpak: flatpak run --command=unimount-install-host-daemon com.mosyans.UniMount"
fi
