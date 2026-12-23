"""Read a generated folder through the production parsers and label each event."""

import json, sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from accessguard.parsers.logs import expand
from accessguard.schema import Entry

FILES = {"nginx": "access.log", "ssh": "auth.log", "app": "portal.jsonl"}


def load(folder):
    """Merge the three logs in time order, as the collectors would deliver them."""
    out = []
    for source, name in FILES.items():
        with (Path(folder) / name).open() as f:
            for line in f:
                out += [Entry(**item) for item in expand(line, source)]
    out.sort(key=lambda e: e.ts)
    return out


class Labels:
    def __init__(self, folder):
        self.scenarios = json.loads((Path(folder) / "attacks.json").read_text())
        self.by_ip = defaultdict(list)
        for s in self.scenarios:
            for ip in s["ips"]:
                self.by_ip[ip].append(s)

    def find(self, ip, ts):
        for s in self.by_ip.get(ip, ()):
            if s["start"] <= ts <= s["end"]:
                return s
        return None


class Bans:
    """Temporary bans in log time, with the same doubling as the API."""

    def __init__(self, base=900, doubling=True):
        self.base, self.doubling = base, doubling
        self.until, self.strikes, self.log = {}, {}, []

    def active(self, ip, ts):
        return self.until.get(ip, 0) > ts

    def add(self, ip, ts, reason=""):
        if self.active(ip, ts):
            return
        n = self.strikes.get(ip, 0)
        self.strikes[ip] = n + 1
        length = min(86400, self.base * 2 ** min(n, 7)) if self.doubling else self.base
        self.until[ip] = ts + length
        self.log.append((ts, ip, ts + length, reason))
