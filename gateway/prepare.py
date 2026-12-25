"""Build the pinned lab edition without modifying an existing Baloo checkout."""

import hashlib, json, os, secrets, shutil, subprocess, zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
runtime = root / ".runtime"
runtime.mkdir(mode=0o700, exist_ok=True)
os.umask(0o077)
rev = "4d4f12823075ddf92df3432ea39917bbfd2d5354"
archive = runtime / "baloo.zip"
if not archive.exists():
    subprocess.run(
        [
            "curl",
            "-fsSL",
            f"https://codeload.github.com/41Baloo/balooProxy/zip/{rev}",
            "-o",
            str(archive),
        ],
        check=True,
    )
if (
    hashlib.sha256(archive.read_bytes()).hexdigest()
    != "b598c6b825986122721fceb00bacc2a5d9128688eac8a45c41db18efd2350975"
):
    raise SystemExit("Unexpected upstream archive. Check the revision and checksum.")
work = runtime / "gateway-build"
with zipfile.ZipFile(archive) as f:
    f.extractall(work)
src = work / ("balooProxy-" + rev)


def edit(file, changes):
    file = src / "core" / file
    text = file.read_text()
    for old, new in changes:
        if old not in text:
            raise RuntimeError(f"Unsupported upstream version in {file}")
        text = text.replace(old, new)
    file.write_text(
        "// Modified for AccessGuard lab on 2026-12-14. See gateway/prepare.py.\n" + text
    )


edit(
    "server/serve.go",
    [
        ('"' + ':80"', '"127.0.0.1:18081"'),
        ('":443"', '"127.0.0.1:18443"'),
        ("http.HandlerFunc(Middleware)", "http.HandlerFunc(observe)"),
        ("defer pnc.PanicHndl()\n\n\tif domains", "defer pnc.PanicHndl()\n\tgo serveFront()\n\n\tif domains"),
        ("InsecureSkipVerify: true", "MinVersion: tls.VersionTLS12"),
        (
            '"https://"+r.Host+r.URL.Path+r.URL.RawQuery',
            '"https://localhost:18443"+r.URL.RequestURI()',
        ),
    ],
)
edit(
    "server/monitor.go",
    [("go commands()", "// No interactive console in the local lab.")],
)
edit(
    "server/middleware.go",
    [
        (
            "func Middleware(writer http.ResponseWriter, request *http.Request)",
            "func middleware(writer http.ResponseWriter, request *http.Request, decision *string)",
        ),
        (
            'SendResponse("Blocked by BalooProxy.',
            '*decision = "block"\n writer.WriteHeader(http.StatusForbidden)\n SendResponse("Blocked by BalooProxy.',
        ),
        (
            "domainSettings.DomainProxy.ServeHTTP(writer, request)",
            '*decision = "allow"\n domainSettings.DomainProxy.ServeHTTP(writer, request)',
        ),
        ("Path:      request.RequestURI,", "Path:      request.URL.Path,"),
        # Splitting at the first colon puts all IPv6 clients into a few shared counters.
        (
            'ip = strings.Split(request.RemoteAddr, ":")[0]',
            "ip, _, _ = net.SplitHostPort(request.RemoteAddr)",
        ),
        # Behind nginx there is no TLS fingerprint. One shared empty value would make
        # every visitor count towards the same limit.
        (
            "botFp = firewall.BotFingerprints[tlsFp]",
            'botFp = firewall.BotFingerprints[tlsFp]\n if behindFront(request) { tlsFp, browser, botFp = "nginx", "nginx", "" }',
        ),
        (
            "susLv := domainData.Stage",
            "susLv := levelFor(request, domainData.Stage)",
        ),
        ("ipCount > proxy.IPRatelimit", "ipCount > ceiling()"),
        # A request that was not challenged cannot fail a challenge.
        (
            "firewall.WindowAccessIpsCookie[proxy.Last10SecondTimestamp][ip]++",
            "if susLv > 0 { firewall.WindowAccessIpsCookie[proxy.Last10SecondTimestamp][ip]++ }",
        ),
    ],
)
edit(
    "config/init.go",
    [
        ('"goProxy/core/server"', ""),
        (
            "dProxy.Transport = &server.RoundTripper{}",
            "dProxy.Transport = http.DefaultTransport",
        ),
        ("vcErr := VersionCheck()", "var vcErr error // pinned offline build"),
        (
            "https://raw.githubusercontent.com/41Baloo/balooProxy/main/global/fingerprints/",
            "fingerprints/",
        ),
    ],
)
edit(
    "config/generate.go",
    [
        ("resp, err := http.Get(url)", "resp, err := os.Open(url)"),
        ("resp.Body", "resp"),
        ('"net/http"', '"os"'),
    ],
)
for name in ("kem.go", "sites.go", "shield.go"):
    shutil.copy(root / "gateway" / name, src / "core/server" / name)
for name in ("signatures.json", "attacks.json"):
    shutil.copy(root / "backend/accessguard/detection" / name, src / "core/server" / name)
os.environ.update(GOCACHE=str(runtime / "gocache"), GOPATH=str(runtime / "gopath"))
go = runtime / "go/bin/go"
subprocess.run(
    [
        str(go) if go.exists() else "go",
        "build",
        "-trimpath",
        "-ldflags=-s -w",
        "-o",
        str(runtime / os.getenv("KEM_BINARY", "kem-edge")),
        ".",
    ],
    cwd=src,
    check=True,
)
if os.getenv("KEM_BINARY"):
    raise SystemExit(0)
edge = runtime / "edge"
edge.mkdir(mode=0o700, exist_ok=True)
shutil.copytree(src / "global/fingerprints", edge / "fingerprints", dirs_exist_ok=True)
if not (edge / "server.key").exists() or not (edge / "server.crt").exists():
    (edge / "tls.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "90",
            "-config",
            "tls.cnf",
            "-keyout",
            "server.key",
            "-out",
            "server.crt",
        ],
        cwd=edge,
        check=True,
    )


def key():
    return secrets.token_hex(32)


config = {
    "proxy": {
        "cloudflare": False,
        "apisecret": key(),
        "adminsecret": key(),
        "secrets": {k: key() for k in ["cookie", "captcha", "javascript"]},
        "ratelimit_time": 60,
        "ratelimits": {
            "requests": 600,
            "unknownFingerprint": 1200,
            "challengeFailures": 100,
            "noRequestsSent": 100,
        },
    },
    "domains": [
        {
            "name": "localhost",
            "scheme": "http",
            "backend": "127.0.0.1:18082",
            "certificate": "server.crt",
            "key": "server.key",
            "firewallRules": [],
            "bypassStage1": 75,
            "bypassStage2": 250,
            "disableBypassStage3": 100,
            "disableRawStage3": 250,
            "disableBypassStage2": 50,
            "disableRawStage2": 75,
        }
    ],
}
# A second setup must not throw away local rules or invalidate issued cookies.
if not (edge / "config.json").exists():
    (edge / "config.json").write_text(json.dumps(config))
(edge / "config.json").chmod(0o600)
