#!/usr/bin/env python3
"""Publish the dashboard's websites through nginx. Runs as root from systemd.

The API runs without privileges and only writes sites.json. This helper treats that file
as untrusted input, accepts nothing but domain names from it and restores the previous
nginx configuration if the new one does not pass "nginx -t".
"""

import json, os, re, socket, subprocess, sys, time
from pathlib import Path

SOURCE = Path(os.getenv("AG_SOURCE", "/var/lib/kemshield/edge/sites.json"))
# The file name sorts last, so an existing website stays the default server.
CONF = Path(os.getenv("AG_CONF", "/etc/nginx/conf.d/zz_accessguard_sites.conf"))
CERTS = Path(os.getenv("AG_CERTS", "/etc/kemshield/sites"))
WEBROOT = Path(os.getenv("AG_WEBROOT", "/var/lib/accessguard-acme"))
STATE = Path(os.getenv("AG_STATE", "/run/accessguard/sites.json"))
NGINX = os.getenv("AG_NGINX", "nginx")
# Called as: command DOMAIN WEBROOT OUTPUT_DIRECTORY. It must write fullchain.pem and
# privkey.pem there. Without it, websites use the self-signed console certificate.
ISSUE = os.getenv("AG_CERT_COMMAND", "")
ADDRESS = os.getenv("AG_ADDRESS", "")
FALLBACK = ("/etc/kemshield/console.crt", "/etc/kemshield/console.key")
DOMAIN = re.compile(r"(?=.{4,253}$)((?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{0,62}")
RETRY, RENEW = 6 * 3600, 30 * 86400
# https://www.cloudflare.com/ips/ Visitors behind it would otherwise share its addresses.
CLOUDFLARE = """
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
2a06:98c0::/29 2c0f:f248::/32
""".split()

PROXY = """    proxy_http_version 1.1;
    # A cached page would still reach a blocked visitor.
    proxy_cache off;
    proxy_next_upstream off;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
    location ^~ /.well-known/acme-challenge/ {
        root %(webroot)s;
        default_type text/plain;
        try_files $uri @gateway;
    }
    location @gateway { proxy_pass http://127.0.0.1:18080; }
    location / { proxy_pass http://127.0.0.1:18080; }
"""


def run(*args, **more):
    return subprocess.run(args, capture_output=True, text=True, timeout=300, **more)


def wanted():
    raw = SOURCE.read_bytes()[:1_000_000]
    names = [s["name"] for s in json.loads(raw)["sites"]]
    return sorted({n for n in names if isinstance(n, str) and DOMAIN.fullmatch(n)})[:50]


def taken():
    """Names that other nginx files already serve."""
    found, ours = set(), False
    for line in run(NGINX, "-T").stdout.splitlines():
        if line.startswith("# configuration file "):
            ours = line[21:].rstrip(":") == str(CONF)
        elif not ours and (m := re.match(r"\s*server_name\s+([^;]+);", line)):
            found.update(m[1].split())
    return found


def lasts(domain, seconds):
    cert, key = CERTS / domain / "fullchain.pem", CERTS / domain / "privkey.pem"
    if not cert.is_file() or not key.is_file():
        return False
    return not run(
        "openssl", "x509", "-in", str(cert), "-noout", "-checkend", str(seconds)
    ).returncode


def pointed(domain):
    """True if a request for the domain arrives at this nginx, directly or via a CDN."""
    token = os.urandom(12).hex()
    probe = WEBROOT / ".well-known/acme-challenge" / f"ag-{token}"
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(token)
    probe.chmod(0o644)
    try:
        # The local resolver may remember for a long time that a new name did not exist,
        # so ask a public one first.
        for resolver in (("--doh-url", "https://cloudflare-dns.com/dns-query"), ()):
            found = run(
                "curl", "-sSLk", "--max-time", "8", "--max-redirs", "2", *resolver,
                "--proto", "=http,https", "--proto-redir", "=http,https",
                f"http://{domain}/.well-known/acme-challenge/{probe.name}",
            )  # fmt: skip
            if found.stdout == token:
                return True
        return False
    finally:
        probe.unlink()


def server(domain):
    proxy = PROXY % {"webroot": WEBROOT}
    trusted = lasts(domain, 0)
    crt, key = FALLBACK
    plain, version = proxy, 0
    if trusted:
        crt, key = CERTS / domain / "fullchain.pem", CERTS / domain / "privkey.pem"
        version = crt.stat().st_mtime_ns  # a renewed file changes the text and reloads
        plain = proxy.replace(
            "location / { proxy_pass http://127.0.0.1:18080; }",
            "location / { return 301 https://$host$request_uri; }",
        )
    real = "".join(f"    set_real_ip_from {n};\n" for n in CLOUDFLARE)
    common = (
        f"    server_name {domain};\n    client_max_body_size 200m;\n"
        f"{real}    real_ip_header CF-Connecting-IP;\n"
    )
    return (
        f"# certificate {version}\n"
        f"server {{\n    listen 80;\n    listen [::]:80;\n{common}{plain}}}\n"
        f"server {{\n    listen 443 ssl;\n    listen [::]:443 ssl;\n{common}"
        f"    ssl_certificate {crt};\n    ssl_certificate_key {key};\n"
        f"    ssl_protocols TLSv1.2 TLSv1.3;\n{proxy}}}\n"
    )


def publish(domains):
    """Return an error text, or nothing when nginx uses the new configuration."""
    text = "# Generated by AccessGuard. Edit websites on the dashboard.\n"
    text += "".join(server(d) for d in domains)
    old = CONF.read_text() if CONF.exists() else None
    if text == old or (old is None and not domains):
        return ""
    CONF.write_text(text)
    CONF.chmod(0o644)
    check = run(NGINX, "-t")
    if check.returncode:
        if old is None:
            CONF.unlink()
        else:
            CONF.write_text(old)
        return check.stderr.strip()[-400:] or "nginx -t failed"
    done = run(NGINX, "-s", "reload")
    time.sleep(1)
    return done.stderr.strip()[-400:] if done.returncode else ""


def attempt(domain):
    """Ask for a certificate at most every six hours, to respect issuer limits."""
    folder = CERTS / domain
    stamp = folder / "attempt"
    if stamp.exists() and time.time() - stamp.stat().st_mtime < RETRY:
        return
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    stamp.touch()
    done = run(*ISSUE.split(), domain, str(WEBROOT), str(folder))
    if done.returncode:
        print(f"{domain}: {(done.stderr or done.stdout)[-400:]}", file=sys.stderr)


def main():
    os.umask(0o022)
    if not SOURCE.exists():
        return
    names = wanted()
    clash = taken().intersection(names)
    mine = [n for n in names if n not in clash]
    WEBROOT.mkdir(parents=True, exist_ok=True)
    error = publish(mine)
    if error:
        print(error, file=sys.stderr)
    states = {n: {"code": "conflict"} for n in clash}
    for n in mine:
        if error:
            states[n] = {"code": "error"}
            continue
        ready = pointed(n)
        if ready and ISSUE and not lasts(n, RENEW):
            attempt(n)
        code = "https" if lasts(n, 0) else "http"
        states[n] = {"code": code if ready else "dns"}
    if not error:
        # Switch the domains that have just received a certificate.
        error = publish(mine)
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"address": ADDRESS or socket.gethostname(), "sites": states}))
    tmp.chmod(0o644)
    tmp.replace(STATE)


if __name__ == "__main__":
    main()
