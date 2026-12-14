#!/bin/bash
set -euo pipefail
install -m 0644 lab/portal.py /opt/kemportal/portal.py
install -m 0600 .runtime/staging/agent.env /etc/kemportal/portal.env
install -m 0600 -o kemportal -g kemportal .runtime/staging/employee.json /var/lib/kemportal/employee.json
install -m 0644 deploy/kemportal.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable kemportal
systemctl restart kemportal
sleep 1
curl -fsS http://127.0.0.1:18082/health >/dev/null
systemctl is-active kemportal
