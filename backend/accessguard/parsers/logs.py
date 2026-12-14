import json, re
from ipaddress import ip_address
from datetime import datetime
from urllib.parse import urlsplit


def parse(line, source):
    if source == "nginx":
        m = re.search(r'^(\S+) .*?\[([^\]]+)\] "(\w+) (\S+) HTTP/[^"]+" (\d{3})', line)
        if not m:
            return
        ip, stamp, method, path, status = m.groups()
        return dict(
            source=source,
            ip=str(ip_address(ip)),
            method=method,
            path=urlsplit(path).path[:180],
            ts=int(datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z").timestamp()),
            status=int(status),
        )
    if source == "ssh":
        m = re.search(
            r"sshd(?:-session)?(?:\[\d+\])?: (Failed|Accepted) (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)",
            line,
        )
        if not m:
            return
        state, user, ip = m.groups()
        return dict(
            source=source,
            ip=str(ip_address(ip)),
            method="SSH",
            path="sshd",
            user=user[:80],
            status=401 if state == "Failed" else 200,
        )
    obj = json.loads(line)
    return {
        **{
            k: v
            for k, v in obj.items()
            if k
            in [
                "ip",
                "site",
                "path",
                "method",
                "ts",
                "user",
                "status",
                "decision",
                "country",
            ]
        },
        "source": source,
    }
