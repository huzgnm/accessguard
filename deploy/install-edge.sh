#!/bin/bash
set -euo pipefail
base=/opt/kemshield
edge=/var/lib/kemshield/edge
release="$base/releases/$(date -u +%Y%m%d%H%M%S)"
install -d -m 755 "$release/backend" "$release/dashboard"
cp -R backend/accessguard "$release/backend/"
cp -R dashboard/dist "$release/dashboard/"
chmod -R a+rX "$release"
install -m 600 .runtime/staging/agent.env /etc/kemshield/api.env
install -o kemshield -g kemshield -m 600 .runtime/staging/operators.json /var/lib/kemshield/operators.json
install -o kemshield -g kemshield -m 600 .runtime/edge/config.json "$edge/config.json"
cp -R .runtime/edge/fingerprints "$edge/"
chown -R kemshield:kemshield "$edge/fingerprints"
if [ ! -e "$edge/server.crt" ] || ! openssl x509 -in "$edge/server.crt" -checkend 604800 -noout >/dev/null; then
  runuser -u kemshield -- openssl req -newkey rsa:2048 -nodes -x509 -days 90 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout "$edge/server.key" -out "$edge/server.crt" 2>/dev/null
fi
chmod 600 "$edge/server.key"
if ! id kemconsole >/dev/null 2>&1; then useradd --system -m -d /var/lib/kemconsole --shell /usr/sbin/nologin kemconsole; fi
install -d -m 700 -o kemconsole -g kemconsole /var/lib/kemconsole/.ssh
f=/var/lib/kemconsole/.ssh/authorized_keys
key="restrict,port-forwarding,permitopen=\"127.0.0.1:8765\",permitopen=\"127.0.0.1:18443\",permitlisten=\"127.0.0.1:1\",command=\"/bin/false\" $(cat .runtime/staging/console.pub)"
touch "$f"
grep -qFx "$key" "$f" || printf '%s\n' "$key" >> "$f"
chmod 600 "$f"
chown kemconsole:kemconsole "$f"
ln -sfn "$release" "$base/current"
install -m 644 deploy/kemshield-{api,edge}.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable kemshield-api kemshield-edge
systemctl restart kemshield-api
for i in $(seq 1 60); do
 if curl -fsS http://127.0.0.1:8765/api/health 2>/dev/null; then break; fi
 sleep 1
done
curl -fsS http://127.0.0.1:8765/api/health
systemctl restart kemshield-edge
sleep 2
systemctl is-active kemshield-api kemshield-edge kemshield-link
curl -fsS http://127.0.0.1:18082/health | grep -o 'Northwind Lab · OK'
curl -fsSL --cookie '' --cacert "$edge/server.crt" https://localhost:18443/ | grep -o 'Đăng nhập nội bộ'
