# AccessGuard notices

AccessGuard is distributed under the GNU General Public License, version 3 (GPL-3.0-only). The full license is in [LICENSE](LICENSE).

## Gateway

The gateway is a modified version of [41Baloo/balooProxy](https://github.com/41Baloo/balooProxy), licensed under GPL-3.0. Credit for the original proxy, its TLS and bot fingerprinting and its browser challenges belongs to 41Baloo and the balooProxy contributors.

[gateway/balooProxy](gateway/balooProxy/) holds the source at revision [4d4f12823075ddf92df3432ea39917bbfd2d5354](https://github.com/41Baloo/balooProxy/tree/4d4f12823075ddf92df3432ea39917bbfd2d5354) with its own [license](gateway/balooProxy/LICENSE) and [README](gateway/balooProxy/README.md). The unmodified source was imported in one commit and AccessGuard's changes were committed after it. The prebuilt binary `oryxBuildBinary` and the sample TLS key and certificate were left out.

Changed files, first modified on 14 December 2026:

- `core/server/serve.go`: listens on loopback only, calls the AccessGuard request hook and requires TLS 1.2 or later with certificate checks.
- `core/server/middleware.go`: reports each decision, reads IPv6 addresses correctly, and takes the check level and limits from AccessGuard.
- `core/server/monitor.go`: runs without the interactive console.
- `core/config/init.go` and `core/config/generate.go`: use local fingerprint files and skip the online version check.

Added by AccessGuard: [kem.go](gateway/kem.go), [shield.go](gateway/shield.go), [sites.go](gateway/sites.go) and the pattern files in [backend/accessguard/detection](backend/accessguard/detection/). [prepare.py](gateway/prepare.py) copies them next to the balooProxy source and builds the program. The upstream credits page remains available at `/_bProxy/credits`.

## Dashboard and dependencies

- Location data is not included. An installation that uses `geo.tsv` built from GeoLite2 must show: This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.
- [world-atlas](https://github.com/topojson/world-atlas) provides map data derived from Natural Earth. See the [world-atlas notice](notices/world-atlas.txt).
- [Inter](https://rsms.me/inter/) is distributed under the [SIL Open Font License 1.1](notices/inter.txt).
- The dashboard uses React, Lucide, D3 Geo and TopoJSON. The [npm lockfile](dashboard/package-lock.json) lists installed packages and versions.
- The [Python requirements](backend/requirements.txt) and upstream [Go module](https://github.com/41Baloo/balooProxy/blob/4d4f12823075ddf92df3432ea39917bbfd2d5354/go.mod) describe the backend and gateway dependencies.

Third-party software, fonts and data remain subject to their respective licenses.
