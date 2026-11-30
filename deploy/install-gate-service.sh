#!/usr/bin/env bash
# Install and start the gate as a localhost-only systemd service on the VM.
# Run ON the VM (as a user with sudo) after the code is at /opt/jobmgr/app
# and /etc/jobmgr/agent_keys.json exists. Does not open any firewall port.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
UNIT=/etc/systemd/system/jobmgr-gate.service

# Refuse to run without the prerequisites, so the service never starts half-configured.
sudo test -f /etc/jobmgr/agent_keys.json || { echo "missing /etc/jobmgr/agent_keys.json" >&2; exit 1; }
sudo test -f /etc/letsencrypt/live/gate.chaitrasmicrogreens.com/fullchain.pem || { echo "missing certificate" >&2; exit 1; }

sudo install -o root -g root -m 0644 "$HERE/jobmgr-gate.service" "$UNIT"
sudo systemctl daemon-reload
sudo systemctl enable --now jobmgr-gate
sleep 4
systemctl is-active jobmgr-gate
curl -sk -o /dev/null -w 'HTTP %{http_code}\n' https://127.0.0.1:8443/decide
