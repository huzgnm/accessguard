# Contributing to AccessGuard

Start with the [local lab](README.en.md#quick-start). Use synthetic events, a disposable database and a checkout with no staging credentials. The dashboard text is in Vietnamese. When changing setup or user-facing behavior, update both [README.md](README.md) and [README.en.md](README.en.md).

## Source tree

| Path | Contents |
| --- | --- |
| [gateway](gateway/) | The Go request hook and the build script |
| [gateway/balooProxy](gateway/balooProxy/) | balooProxy source by 41Baloo, with AccessGuard's changes committed on top |
| [backend/accessguard](backend/accessguard/) | FastAPI routes, authentication, storage, rules, anomaly scoring and parsers |
| [backend/tests](backend/tests/) | Isolated API, policy and parser tests |
| [agent](agent/) | File collector, checkpoint handling and the nftables enforcer |
| [evaluation](evaluation/) | Labelled log generator, replay, Fail2ban comparison, benchmark and live demo |
| [dashboard/src](dashboard/src/) | React and TypeScript interface, charts, globe and styles |
| [lab](lab/) | Local HTTP origin and the separate employee portal |
| [scripts](scripts/) | Setup, launcher, verification and source packaging |
| [deploy](deploy/) | Private staging service and installation templates |

## Development

Run `sh scripts/setup.sh` once from the repository root. It creates `backend/.venv`, installs the dashboard dependencies with `npm ci`, builds the UI and prepares the gateway. Python dependencies come from [requirements.txt](backend/requirements.txt). The [lock file](backend/requirements.lock) records a development environment for comparison.

Start `python3 scripts/lab.py` and wait for the dashboard URL. To work on the UI, open another terminal and run `npm --prefix dashboard run dev`. The Vite server starts on `127.0.0.1:5173` by default and forwards `/api` requests to the local API. The dashboard served on port 8765 uses the last production build.

Edit the Go files in [gateway](gateway/) for gateway changes. Change [gateway/balooProxy](gateway/balooProxy/) only where the proxy itself must behave differently. Attack patterns are in [attacks.json](backend/accessguard/detection/attacks.json). Stop the lab and run `python3 gateway/prepare.py` to rebuild. It keeps an existing configuration and certificate. Changes inside `.runtime/gateway-build/` are overwritten during preparation. To update balooProxy, import the new upstream source in its own commit, reapply the changes after it and update the notices.

## Verification

With the lab stopped, check the backend, compile the UI and exercise the local HTTPS path.

```sh
backend/.venv/bin/python -m pytest -q backend/tests
npm --prefix dashboard run build
scripts/test-gateway.sh
sh scripts/check-lab.sh
```

To run the same tests on PostgreSQL, set `KEM_TEST_DATABASE` to the SQLAlchemy URL of an empty database. After changing a rule or the baseline, follow the [evaluation procedure](docs/evaluation.md) and update its numbers.

The final command starts the lab, checks the origin response and live proxy event, then stops the processes it started. The [CI workflow](.github/workflows/ci.yml) runs the build, tests and source export on Linux.

For UI changes, start the lab again and run `(cd dashboard && node smoke.mjs)` with Google Chrome installed. Browser screenshots stay under `.runtime/`. Keep the separate staging scenario out of routine local checks.

## Sending changes

Describe the behavior you changed, how to reproduce it locally and which checks you ran. Include a regression test for changes to parsers, policy precedence, expiry or event counting. Use documentation IP addresses and synthetic accounts in examples.

Exclude credentials, private endpoints, runtime files, real access logs and identifying screenshots from commits and issue reports. Check `git diff --cached` before committing. Use [GitHub issues](https://github.com/huzgnm/accessguard/issues) for ordinary bugs and feature requests. Keep sensitive reports out of public issues.

To build a shareable source archive, run `python3 scripts/package.py`. Review its file list when adding a source directory or a new file type. The archive is written to `artifacts/accessguard-source.zip`.
