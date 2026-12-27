# AccessGuard

[Tiếng Việt](README.md) · [Configuration and API](docs/reference.md) · [Evaluation (Vietnamese)](docs/evaluation.md) · [Server deployment](docs/staging.md) · [Contributing](CONTRIBUTING.md)

AccessGuard is a web application firewall with anomaly detection for company networks. Its gateway sits in front of a website, blocks attacks and forwards the rest. A separate engine reads nginx, SSH and application logs to find password guessing and account takeover.

It is a graduation project in information technology at Dai Nam University, Vietnam. The dashboard is in Vietnamese.

![AccessGuard statistics page with simulated data](docs/images/overview.png)

## Features

- **17 attack modules:** SQL injection, XSS, command injection, path traversal, Log4Shell, XXE, SSRF, dangerous uploads, scanners and more. Each one can be off, audit only, balanced or strict.
- **HTTP flood limits:** requests, attacks and 403 or 404 errors per address.
- **Bot check:** a JavaScript challenge or captcha.
- **Custom rules:** allow, block or challenge by address, country, path, query, User-Agent, referrer and method.
- **Sign-in anomaly detection:** 10 sliding-window rules combined with an Isolation Forest.
- **Several websites:** add a domain and a backend address, HTTPS certificates are issued automatically.
- **Live statistics:** traffic, a 3D map of visitors, attacking addresses, an audit log, Telegram and email alerts.

## Quick start

Use Linux or macOS with Git, Python 3.13 with `venv`, Node.js 22 or newer, Go, curl and OpenSSL. The first build downloads dependencies and a pinned source archive.

```sh
git clone https://github.com/huzgnm/accessguard.git
cd accessguard
sh scripts/setup.sh
python3 scripts/lab.py
```

Open [the dashboard](http://127.0.0.1:8765/). A local installation grants administrator access without a password. **Do not publish this port.** Press `Ctrl+C` to stop.

**Mô phỏng** (simulation) shows sample data. To block a real attack, select **Thực tế** (live), open **Website** and add `shop.example.com` with the backend `127.0.0.1:18082`. Then send a normal request and a SQL injection.

```sh
curl -H 'Host: shop.example.com' -H 'X-Real-IP: 192.0.2.10' http://127.0.0.1:18080/
curl -H 'Host: shop.example.com' -H 'X-Real-IP: 192.0.2.10' "http://127.0.0.1:18080/?id=1'%20OR%20'1'='1"
```

The first returns the sample page. The second returns 403 and appears under **Tấn công** (attacks) within a few seconds.

## How requests flow

| Service | Local address | Role |
| --- | --- | --- |
| Gateway behind nginx | `127.0.0.1:18080` | Serves the websites added on the dashboard. Trusts `X-Real-IP`, so only nginx may reach it |
| Gateway over HTTPS | `https://localhost:18443` | Serves the sample application directly |
| HTTP listener | `127.0.0.1:18081` | Secondary gateway listener |
| Sample application | `127.0.0.1:18082` | Confirms that a request reached the origin |
| Dashboard and API | `http://127.0.0.1:8765` | Serves the React dashboard, ingests events and manages rules |

The gateway checks blocked addresses, custom rules, attack modules, rate limits and the browser check, in that order. It writes decisions to `traffic.jsonl`. The API imports them and writes `policy.json` and `sites.json`, which the gateway reads about once per second. A change on the dashboard needs no restart.

The gateway is built on [balooProxy](https://github.com/41Baloo/balooProxy) by 41Baloo (GPL-3.0). Its source is in [gateway/balooProxy](gateway/balooProxy/). AccessGuard adds [kem.go](gateway/kem.go), [shield.go](gateway/shield.go) and [sites.go](gateway/sites.go). See [what comes from balooProxy and what was added](NOTICE.md#gateway).

## Import an application event

With the lab running, send one test record through the collector.

```sh
printf '%s\n' '{"ip":"192.0.2.20","method":"POST","path":"/login","user":"sample","status":200,"decision":"allow","country":"VN"}' > .runtime/example.jsonl
export KEM_AGENT_TOKEN="$(cat .runtime/agent.key)"
backend/.venv/bin/python agent/collect.py app .runtime/example.jsonl --site portal.example --checkpoint .runtime/example.offset
```

The first run prints `{'received': 1}`. The event appears under **Sự kiện** (events). A second run skips the acknowledged line. The collector also reads nginx access logs and sshd messages. Use `--follow` to keep reading.

## Demonstration with a simulated company

`evaluation/live.py` writes the logs of 50 employees and several attacks in real time. It sends no network traffic. With the lab running, open four terminals and set `KEM_AGENT_TOKEN` in each as above.

```sh
backend/.venv/bin/python agent/collect.py nginx .runtime/live/access.log --follow
backend/.venv/bin/python agent/collect.py ssh .runtime/live/auth.log --follow
backend/.venv/bin/python agent/collect.py app .runtime/live/portal.jsonl --follow
backend/.venv/bin/python evaluation/live.py .runtime/live --minutes 6
```

[compose.yaml](compose.yaml) runs the same scenario with PostgreSQL in Docker.

## Tests

```sh
backend/.venv/bin/python -m pytest -q backend/tests   # API and detection engine
scripts/test-gateway.sh                               # attack modules and limits in the gateway
npm --prefix dashboard run build                      # type check and build
(cd dashboard && node smoke.mjs)                      # every switch in Chrome, needs the lab
```

## Limits

- The gateway inspects the first 32 KB of a request body. An attack after that point goes unnoticed.
- Pattern matching can miss new variants and block ordinary requests. Start with audit only on a real website.
- Automatic blocking by sign-in behaviour is off by default.
- Detection figures are [measured on simulated logs](docs/evaluation.md). They do not cover the gateway modules. DDoS capacity has yet to be measured.

## License

AccessGuard is distributed under the [GNU General Public License, version 3](LICENSE). See [NOTICE.md](NOTICE.md) for the upstream revision, modifications and third-party credits.
