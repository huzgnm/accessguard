#!/bin/bash
# Install the website publisher. Run as root after install-edge.sh.
# Settings go to /etc/kemshield/sites.env, see docs/staging.md.
set -euo pipefail
install -m 755 deploy/sites.py deploy/cert-aapanel.py /opt/kemshield/
install -m 644 deploy/accessguard-sites.{service,path,timer} /etc/systemd/system/
install -d -m 700 /etc/kemshield/sites
systemctl daemon-reload
systemctl enable --now accessguard-sites.path accessguard-sites.timer
systemctl restart accessguard-sites.path
systemctl start accessguard-sites.service
