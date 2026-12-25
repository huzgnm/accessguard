# AccessGuard notices

AccessGuard is distributed under the GNU General Public License, version 3 (GPL-3.0-only). The full license is in [LICENSE](LICENSE).

## Gateway

The build uses [41Baloo/balooProxy](https://github.com/41Baloo/balooProxy) at commit [4d4f12823075ddf92df3432ea39917bbfd2d5354](https://github.com/41Baloo/balooProxy/tree/4d4f12823075ddf92df3432ea39917bbfd2d5354). The [upstream license](https://github.com/41Baloo/balooProxy/blob/4d4f12823075ddf92df3432ea39917bbfd2d5354/LICENSE) is included here unchanged. Credit for the original proxy and its challenge mechanisms belongs to the balooProxy authors.

On 14 December 2026, AccessGuard adapted the gateway to bind to loopback, use local fingerprint data, operate without the interactive console, load a policy snapshot and report request decisions. The upstream credits route remains available at `/_bProxy/credits`.

The [build recipe](gateway/prepare.py) records the revision, checks the source archive and applies the modifications. The [request hook](gateway/kem.go) is part of this repository. The source package excludes downloaded build trees and executables.

## Dashboard and dependencies

- Location data is not included. An installation that uses `geo.tsv` built from GeoLite2 must show: This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.
- [world-atlas](https://github.com/topojson/world-atlas) provides map data derived from Natural Earth. See the [world-atlas notice](notices/world-atlas.txt).
- [Inter](https://rsms.me/inter/) is distributed under the [SIL Open Font License 1.1](notices/inter.txt).
- The dashboard uses React, Lucide, D3 Geo and TopoJSON. The [npm lockfile](dashboard/package-lock.json) lists installed packages and versions.
- The [Python requirements](backend/requirements.txt) and upstream [Go module](https://github.com/41Baloo/balooProxy/blob/4d4f12823075ddf92df3432ea39917bbfd2d5354/go.mod) describe the backend and gateway dependencies.

Third-party software, fonts and data remain subject to their respective licenses.
