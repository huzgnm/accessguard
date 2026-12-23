"""Mirror the blocklist into nftables on a Linux host.

Run as root next to the protected service. Every element carries its own timeout, so the
kernel lifts a block on time even when this process or the API has stopped.

    python3 agent/enforce.py --url http://127.0.0.1:8765 --never 192.0.2.10

--dry-run prints the nft commands and changes nothing. Uses only the standard library.
"""

import argparse, ipaddress, json, os, subprocess, sys, time, urllib.request

TABLE = "inet kemshield"
SETUP = f"""add table {TABLE}
add set {TABLE} blocked4 {{ type ipv4_addr; flags timeout; }}
add set {TABLE} blocked6 {{ type ipv6_addr; flags timeout; }}
add chain {TABLE} input {{ type filter hook input priority -10; policy accept; }}
flush chain {TABLE} input
add rule {TABLE} input ip saddr @blocked4 counter drop
add rule {TABLE} input ip6 saddr @blocked6 counter drop
flush set {TABLE} blocked4
flush set {TABLE} blocked6
"""


def usable(blocked, never):
    """Keep valid addresses only. Nothing from the API reaches nft as raw text."""
    out = {}
    for text, until in blocked.items():
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_unspecified or any(ip in n for n in never):
            continue
        out[ip] = int(until)
    return out


def plan(current, wanted, now):
    """Return nft commands that turn the current state into the wanted one."""
    lines = []
    for ip in current:
        if current[ip] > now and wanted.get(ip) != current[ip]:
            lines.append(f"delete element {TABLE} blocked{ip.version} {{ {ip} }}")
    for ip, until in wanted.items():
        if until > now and current.get(ip) != until:
            lines.append(
                f"add element {TABLE} blocked{ip.version} {{ {ip} timeout {until - now}s }}"
            )
    return "".join(line + "\n" for line in lines)


def apply(script, dry):
    if dry:
        print(script, end="", flush=True)
        return
    subprocess.run(["nft", "-f", "-"], input=script, text=True, check=True)


def fetch(url, token):
    request = urllib.request.Request(
        url + "/api/agent/blocklist", headers={"X-Agent-Key": token}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=5) as r:
        return json.load(r)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--interval", type=float, default=2)
    p.add_argument("--never", action="append", default=[], metavar="CIDR", help="Address or network that is never dropped, such as your admin address")  # fmt: skip
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--once", action="store_true")
    a = p.parse_args()
    never = [ipaddress.ip_network(n, strict=False) for n in a.never]
    token = os.environ["KEM_AGENT_TOKEN"]
    current, ready = {}, False
    while True:
        try:
            data = fetch(a.url, token)
            # Use the server clock for remaining time.
            clock = int(data["now"])
            wanted = usable(data["blocked"], never)
            if not ready:
                apply(SETUP, a.dry_run)
                current, ready = {}, True
            script = plan(current, wanted, clock)
            if script:
                apply(script, a.dry_run)
            current = wanted
        except (OSError, ValueError, KeyError) as e:
            print(f"Chưa lấy được danh sách chặn: {type(e).__name__}", file=sys.stderr)
        except subprocess.CalledProcessError:
            # An element may have expired between two commands. Rebuild the sets.
            ready = False
        if a.once:
            break
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
