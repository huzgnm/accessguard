"""Build the gateway from gateway/balooProxy and the AccessGuard files next to it."""

import json, os, secrets, shutil, subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
runtime = root / ".runtime"
runtime.mkdir(mode=0o700, exist_ok=True)
os.umask(0o077)
# A build uses the balooProxy source kept in this repository, plus the files below.
src = runtime / "gateway-build/balooProxy"
shutil.rmtree(src, ignore_errors=True)
shutil.copytree(root / "gateway/balooProxy", src)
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
