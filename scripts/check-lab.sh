#!/bin/sh
# A single local request checks the same path as the README walkthrough.
set -eu
cd "$(dirname "$0")/.."

log=$(mktemp)
python3 scripts/lab.py >"$log" 2>&1 &
launcher=$!
stop_lab() {
  kill -TERM "$launcher" 2>/dev/null || true
  wait "$launcher" 2>/dev/null || true
  rm -f "$log"
}
trap stop_lab EXIT
trap 'exit 1' INT TERM

for attempt in $(seq 1 90); do
  if ! kill -0 "$launcher" 2>/dev/null; then
    cat "$log" >&2
    echo "Lab failed to start. Check .runtime/*.log." >&2
    exit 1
  fi
  if grep -q "http://127.0.0.1:8765" "$log"; then
    break
  fi
  sleep 1
done
if ! grep -q "http://127.0.0.1:8765" "$log"; then
  echo "The lab did not start within 90 seconds." >&2
  exit 1
fi
curl -fsS --max-time 5 http://127.0.0.1:8765/api/health | grep -q '"ready":true'
started=$(date +%s)
page=$(curl -fsSL --max-time 15 --retry 3 --retry-connrefused --cookie '' \
  --cacert .runtime/edge/server.crt https://localhost:18443/)
printf '%s' "$page" | grep -q 'Đã đến máy chủ ứng dụng.'

python3 - "$started" <<'PY'
import json
import sys
import time
from urllib.request import urlopen

for _ in range(15):
    with urlopen("http://127.0.0.1:8765/api/overview?mode=live", timeout=5) as response:
        data = json.load(response)
    if data["gateway"] and any(
        item["ts"] >= int(sys.argv[1])
        and item["source"] == "proxy"
        and item["action"] == "allow"
        and item["path"] == "/"
        for item in data["items"]
    ):
        print("The origin responded and the proxy event reached the dashboard.")
        break
    time.sleep(1)
else:
    raise SystemExit("No matching live gateway event appeared.")
PY
