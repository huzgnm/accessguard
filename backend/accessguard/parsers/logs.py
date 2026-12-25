import json, os, re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from zoneinfo import ZoneInfo

FIELDS = "ip site path method ts user status decision country signal rule limit".split()
MONTHS = {
    m: i
    for i, m in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1
    )
}
# nginx escapes quotes inside fields, so the quoted request cannot be forged by a
# client. The remote user is free text and may contain spaces or brackets.
NGINX = re.compile(
    r"^(\S+) \S+ .*?\[(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)\] "
    r'"([A-Za-z]+) (\S+) HTTP/[^"]+" (\d{3})(?: |$)'
)
# The account name is chosen by the client. Anchoring both ends and taking the last
# "from ADDRESS port N" stops a name such as "x from 10.0.0.1" replacing the source.
SSH = re.compile(
    r"^(?:(?P<stamp>[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ )?"
    r"sshd(?:-session)?(?:\[\d+\])?: (?:message repeated (?P<n>\d+) times: \[ )?"
    r"(?P<state>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?\]?$"
)


def zone():
    return ZoneInfo(os.getenv("KEM_LOG_TZ", "Asia/Ho_Chi_Minh"))


def syslog_time(stamp):
    """Classic syslog omits the year. Assume the most recent matching date."""
    if stamp[0].isdigit():
        value = datetime.fromisoformat(stamp)
        return int(
            (value if value.tzinfo else value.replace(tzinfo=zone())).timestamp()
        )
    month, day, clock = stamp.split()
    hour, minute, second = map(int, clock.split(":"))
    today = datetime.now(zone())
    for year in range(today.year, today.year - 9, -1):
        try:
            value = datetime(
                year, MONTHS[month], int(day), hour, minute, second, tzinfo=zone()
            )
        except ValueError:  # 29 February
            continue
        if value <= today + timedelta(days=1):
            return int(value.timestamp())
    raise ValueError(stamp)


def parse(line, source):
    """Return one event, or None when the line is not relevant."""
    found = expand(line, source)
    return found[0] if found else None


def expand(line, source):
    """Return every event a line stands for. sshd folds repeats into one line."""
    if isinstance(line, bytes):
        line = line.decode("utf8", "replace")
    line = line.rstrip("\r\n")
    if source == "nginx":
        m = NGINX.match(line)
        if not m:
            return []
        ip, day, month, year, hh, mm, ss, sign, zh, zm, method, path, status = (
            m.groups()
        )
        offset = timedelta(hours=int(zh), minutes=int(zm))
        stamp = datetime(
            int(year), MONTHS[month], int(day), int(hh), int(mm), int(ss),
            tzinfo=timezone(-offset if sign == "-" else offset),
        )  # fmt: skip
        return [
            dict(
                source=source,
                ip=str(ip_address(ip)),
                method=method[:20],
                # Entry classifies the query string and then removes it.
                path=path,
                ts=int(stamp.timestamp()),
                status=int(status),
            )
        ]
    if source == "ssh":
        m = SSH.match(line)
        if not m:
            return []
        item = dict(
            source=source,
            ip=str(ip_address(m["ip"])),
            method="SSH",
            path="sshd",
            user=m["user"][:80],
            status=401 if m["state"] == "Failed" else 200,
        )
        if m["stamp"]:
            item["ts"] = syslog_time(m["stamp"])
        return [dict(item) for _ in range(min(int(m["n"] or 1), 100))]
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError("Không phải bản ghi JSON")
    return [{**{k: obj[k] for k in FIELDS if k in obj}, "source": source}]
