#!/bin/bash
set -euo pipefail
if ! id kemlink >/dev/null 2>&1; then useradd --system -m -d /var/lib/kemlink --shell /usr/sbin/nologin kemlink; fi
if ! id kemportal >/dev/null 2>&1; then useradd --system -d /var/lib/kemportal --shell /usr/sbin/nologin kemportal; fi
install -d -m 700 -o kemlink -g kemlink /var/lib/kemlink/.ssh
install -d -m 700 -o kemportal -g kemportal /var/lib/kemportal
install -d -m 755 /opt/kemportal
install -d -m 700 /etc/kemportal
test -n "$LINK_PUB"
key="restrict,port-forwarding,permitopen=\"127.0.0.1:18082\",permitlisten=\"127.0.0.1:18765\",command=\"/bin/false\" $LINK_PUB"
f=/var/lib/kemlink/.ssh/authorized_keys
touch "$f"
grep -qFx "$key" "$f" || printf '%s\n' "$key" >> "$f"
chown kemlink:kemlink "$f"
chmod 600 "$f"
