#!/bin/sh
set -e

if ! getent group opensphere >/dev/null 2>&1; then
  groupadd --system opensphere
fi
if ! getent passwd opensphere >/dev/null 2>&1; then
  useradd --system --gid opensphere --home-dir /var/lib/opensphere --shell /usr/sbin/nologin opensphere
fi

install -d -m 0750 -o opensphere -g opensphere /var/lib/opensphere
install -d -m 0750 -o root -g opensphere /etc/opensphere

if [ ! -f /etc/opensphere/server.env ]; then
  cat >/etc/opensphere/server.env <<'EOF'
OPENSPHERE_HOST=0.0.0.0
OPENSPHERE_PORT=8443
OPENSPHERE_DATA_DIR=/var/lib/opensphere
OPENSPHERE_ENABLE_LIVE_DRIVERS=1
EOF
  chmod 0640 /etc/opensphere/server.env
  chown root:opensphere /etc/opensphere/server.env
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable opensphere-server.service || true
fi
