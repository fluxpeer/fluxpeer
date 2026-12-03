#!/bin/sh
set -e
mkdir -p /etc/fluxpeer
chmod 700 /etc/fluxpeer
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  if systemctl is-enabled --quiet fluxpeer.service 2>/dev/null; then
    systemctl try-restart fluxpeer.service || true
  else
    systemctl enable fluxpeer.service || true
  fi
fi
