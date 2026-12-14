#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! /usr/bin/python3 -c 'import ensurepip' 2>/dev/null || ! test -x /usr/lib/postgresql/17/bin/postgres; then
  apt-get install -y --no-install-recommends --no-upgrade python3-venv postgresql-17
fi
if ! id kemshield &>/dev/null; then useradd --system --home-dir /var/lib/kemshield --shell /usr/sbin/nologin kemshield; fi
install -d -m 0755 /opt/kemshield /opt/kemshield/releases
install -d -o kemshield -g kemshield -m 0700 /var/lib/kemshield /var/lib/kemshield/edge
install -d -m 0700 /etc/kemshield
pg_isready -q || pg_ctlcluster 17 main start
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -c "SELECT 1" >/dev/null
if ! runuser -u postgres -- psql -XAtc "select 1 from pg_roles where rolname='kemshield'" | grep -qx 1; then
 runuser -u postgres -- createuser --no-superuser --no-createdb --no-createrole kemshield
fi
if ! runuser -u postgres -- psql -XAtc "select 1 from pg_database where datname='kemshield'" | grep -qx 1; then
 runuser -u postgres -- createdb -O kemshield kemshield
fi
runuser -u kemshield -- psql -XAtd kemshield -c 'SELECT current_database(),current_user'
test -d /opt/kemshield/venv || python3 -m venv /opt/kemshield/venv

umask 022
/opt/kemshield/venv/bin/python -m pip install -r /opt/kemshield/requirements.txt
chmod -R a+rX /opt/kemshield/venv
