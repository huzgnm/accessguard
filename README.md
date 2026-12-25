# AccessGuard

[Tiếng Việt](README.vi.md) · [Configuration and API](docs/reference.md) · [Evaluation (Vietnamese)](docs/evaluation.md) · [Private staging](docs/staging.md) · [Contributing](CONTRIBUTING.md)

AccessGuard is a Layer 7 reverse proxy and access monitoring lab. It pairs the HTTP challenge and rate limiting features of [balooProxy](https://github.com/41Baloo/balooProxy) with a dashboard that shows what the proxy forwarded, what the application accepted, and which policy was in effect.

For example, a sign-in can appear twice in the event log. An `allow` from the proxy means the request reached the forwarding step. A subsequent `401` from the application means authentication failed. AccessGuard keeps both records so you can investigate the request and change the relevant policy.

The project is intended for local evaluation and private staging. The supplied gateway serves `localhost` only. Detection and false positive rates are [measured on simulated logs](docs/evaluation.md). DDoS mitigation capacity has yet to be measured.

## Quick start

Use a Linux or macOS machine with Git, Python 3.13 with `venv`, Node.js 22 or newer, npm, Go, curl and OpenSSL. The first build downloads dependencies and a pinned source archive. Run the lab as a regular user.

```sh
git clone https://github.com/huzgnm/kemshield.git
cd kemshield
sh scripts/setup.sh
python3 scripts/lab.py
```

Open [the dashboard](http://127.0.0.1:8765/) once the launcher prints its URL. The interface is in Vietnamese. A fresh local installation grants administrator access without a password. **Keep the dashboard on loopback and do not publish or forward its port.**

In a second terminal, run these commands from the repository root.

```sh
curl -fsS http://127.0.0.1:8765/api/health
curl -fsSL --cookie '' --cacert .runtime/edge/server.crt https://localhost:18443/
```

The first command returns `{"ready":true}`. The second follows the gateway's redirects, accepts its cookie and verifies the development certificate. The sample application responds with **Đã đến máy chủ ứng dụng.**

Select **Thực tế** (live), then **Sự kiện** (events). Within a few seconds you should see a `proxy` event for `GET /` on `localhost`. A challenge and a forwarded request can occupy separate rows. Press `Ctrl+C` in the first terminal to stop the API, gateway and sample application. Run `python3 scripts/lab.py` to start them again.

## How requests flow

| Service | Local address | Role |
| --- | --- | --- |
| HTTPS gateway | `https://localhost:18443` | Applies IP policies and balooProxy checks, then forwards accepted requests |
| HTTP listener | `127.0.0.1:18081` | Secondary gateway listener. Use HTTPS for the walkthrough |
| Sample application | `127.0.0.1:18082` | Returns a page confirming that the request reached the origin |
| Dashboard and API | `http://127.0.0.1:8765` | Serves the React dashboard, ingests events and manages policies |

The gateway writes decisions to `.runtime/edge/traffic.jsonl`. The FastAPI service imports complete lines, scores each event and stores the results in SQLite. It writes active IP blocks to `.runtime/edge/policy.json`. The gateway reads that file about once per second, so a policy change does not require a restart or an API call on each request.

The [gateway build](gateway/prepare.py) checks the SHA-256 digest of [balooProxy at revision 4d4f128](https://github.com/41Baloo/balooProxy/tree/4d4f12823075ddf92df3432ea39917bbfd2d5354), applies the local changes and compiles the [Go integration](gateway/kem.go). The downloaded tree and binary stay under `.runtime/`.

## Reading the dashboard

| Mode | Data source | Effect of a policy |
| --- | --- | --- |
| **Mô phỏng** (simulation) | Generated totals and a separate set of 100 sample rows | Changes matching sample rows only. The totals stay unchanged and no network traffic is generated |
| **Thực tế** (live) | Gateway decisions and events submitted by agents | Changes enforcement for the local gateway and integrated applications |

The dashboard refreshes roughly every 2.5 seconds. It divides the last 5, 15 or 60 minutes into 60 intervals. Totals count events across the selected window. The event table and risk view use the most recent 100 rows. The browser displays timestamps in its own time zone.

The map counts blocked events that include a country code. A request from the local lab normally has no country attached. Filtering by website changes the view. Policies and rate counters still apply across sites.

## Import an application event

With the lab running, create a one-line test log and send it through the collector. The address below is example data. The collector sends the record to the local API.

```sh
printf '%s\n' '{"ip":"192.0.2.20","method":"POST","path":"/login","user":"sample","status":200,"decision":"allow","country":"VN"}' > .runtime/example.jsonl
export KEM_AGENT_TOKEN="$(cat .runtime/agent.key)"
backend/.venv/bin/python agent/collect.py app .runtime/example.jsonl --site portal.example --checkpoint .runtime/example.offset
```

The first import prints `{'received': 1}`. In **Thực tế**, select `portal.example` and look for `POST /login`. Rerunning just the collector command skips the line already acknowledged by the API.

The collector also understands Nginx access logs and selected sshd authentication messages. Use `--follow` to keep reading and a separate checkpoint per input file. See the [event schema and agent API](docs/reference.md#event-ingestion) before importing logs.

## Access policies

Under **Chính sách** (policies), select **Thêm chính sách** (add policy), choose a target, enter a reason and set a lifetime of 1 to 1,440 minutes. The default is 15 minutes. **Nhật ký kiểm toán** records additions, removals and expiry.

| Policy | Behavior in live mode |
| --- | --- |
| `ip` | The gateway returns HTTP 403 for the address. The application decision API also denies it |
| `account` | An application checking the decision API can deny a new sign-in for that username. Existing sessions continue |
| `trust` | The decision API allows the IP even when an account lock matches. Automatic IP blocking skips the address. balooProxy still runs its own checks |

Automatic blocking starts **off**. Review the [rule details](docs/reference.md#rules-and-scoring) before enabling it under **Cài đặt** (settings). The rules cover password guessing, password spraying, distributed attacks, credential stuffing, path scanning, SQL injection, XSS, path traversal, request rate and probing of admin pages. Blocks start at 15 minutes and double for repeat offenders within seven days, up to 24 hours.

An automatic account lock refuses sign-ins from unfamiliar addresses only. The owner still gets in from any address with a successful sign-in at least 12 hours old, so failing on purpose does not lock somebody else out. A lock set by an operator applies everywhere. The `viewer` role may lift blocks but cannot add policies or change rules.

An Isolation Forest learns from 8,000 normal activity windows. Its score is not a probability of attack and never blocks alone. It leads to a block only together with an unfamiliar address and at least one more sign on the same account: a new country or three wrong guesses just before.

## Configuration and operations

For a local run, the launcher creates the agent key and uses SQLite in `.runtime/kem.db`. The build generates the gateway configuration and a self-signed development certificate. Rebuilding keeps an existing configuration and certificate.

- [Configuration and API](docs/reference.md) covers environment variables, PostgreSQL, alert delivery, event fields, endpoints and troubleshooting.
- [Private staging](docs/staging.md) describes the two-host layout, operator roles, service files and prerequisites for the sample employee portal.
- [Contributing](CONTRIBUTING.md) covers the source tree, development workflow and verification steps.

The gateway can drop telemetry when its queue fills. Database events are deleted after 30 days (`KEM_RETENTION_DAYS`) and the gateway rotates its event file at 64 MB. Plan storage and access to IP addresses, usernames and paths before collecting real data. On Linux, [agent/enforce.py](agent/enforce.py) can mirror the blocklist into nftables. The project does not lock operating system accounts or provide upstream network capacity protection.

## Demonstration with a simulated company

`evaluation/live.py` writes the logs of 50 employees and several attacks in real time. It only writes files and sends no network traffic. With the lab running and automatic blocking enabled, open four terminals and set `KEM_AGENT_TOKEN` in each as above.

```sh
backend/.venv/bin/python agent/collect.py nginx .runtime/live/access.log --follow
backend/.venv/bin/python agent/collect.py ssh .runtime/live/auth.log --follow
backend/.venv/bin/python agent/collect.py app .runtime/live/portal.jsonl --follow
backend/.venv/bin/python evaluation/live.py .runtime/live --minutes 6
```

[compose.yaml](compose.yaml) runs the same scenario with PostgreSQL in Docker. The commands are at the top of that file.

## Tests

Run the backend tests and rebuild the dashboard after setup.

```sh
backend/.venv/bin/python -m pytest -q backend/tests
npm --prefix dashboard run build
```

With the local lab running and Google Chrome installed, run the browser smoke test from the dashboard directory.

```sh
(cd dashboard && node smoke.mjs)
```

The test checks desktop and mobile layouts, navigation, event search and the creation and removal of a simulation policy.

## License

AccessGuard is distributed under the [GNU General Public License, version 3](LICENSE). See [NOTICE.md](NOTICE.md) for the upstream revision, modifications and third-party credits.
