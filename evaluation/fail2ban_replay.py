"""Replay logs through the real Fail2ban filters and failure counter.

Uses Fail2ban 1.1.0 from a source checkout: its shipped sshd and nginx-botsearch filters,
its date detection and its FailManager. Fail2ban's own MyTime hook supplies log time, the
way its test suite does. Only the firewall action is replaced, with a list of bans.
"""

import configparser, logging, re, sys
from pathlib import Path
from replay import Bans

HERE = Path(__file__).resolve().parent
UNITS = {"m": 60, "h": 3600}


def seconds(text):
    return int(text[:-1]) * UNITS[text[-1]] if text[-1] in UNITS else int(text)


class Jail:
    """What a Filter needs from a jail, without threads or a database."""

    database = None

    def __init__(self, name, bans):
        self.name, self.bans, self.idle = name, bans, False

    def putFailTicket(self, ticket):
        self.bans.add(str(ticket.getID()), int(ticket.getTime()), self.name)


def build(source, name, jail, options):
    from fail2ban.client.filterreader import FilterReader
    from fail2ban.server.filter import Filter

    own = HERE / "fail2ban/filter.d" / f"{name}.conf"
    base = HERE / "fail2ban" if own.exists() else source / "config"
    reader = FilterReader(name, name, {}, basedir=str(base), share_config=None)
    if not reader.read():
        raise RuntimeError(f"Không đọc được bộ lọc {name}")
    reader.getOptions(None)
    f = Filter(jail)
    f.setMaxRetry(int(options["maxretry"]))
    f.setFindTime(seconds(options["findtime"]))
    f.setUseDns("no")
    count = 0
    for command in reader.convert():
        key, values = command[2], command[3:]
        if command[0] == "multi-set":
            values = command[3]
        for value in values:
            if key == "addfailregex":
                f.addFailRegex(value)
                count += 1
            elif key == "addignoreregex":
                f.addIgnoreRegex(value)
            elif key == "prefregex":
                f.prefRegex = value
            elif key == "datepattern":
                f.setDatePattern(value)
            elif key == "maxlines":
                f.setMaxLines(value)
    if not count:
        raise RuntimeError(f"Bộ lọc {name} không có failregex")
    return f


def replay(source, folder):
    sys.path.insert(0, str(Path(source).resolve()))
    from fail2ban.server.mytime import MyTime

    logging.getLogger("fail2ban").setLevel(logging.CRITICAL)
    local = configparser.ConfigParser()
    local.read(HERE / "fail2ban/jail.local")
    bans = Bans(seconds(local["DEFAULT"]["bantime"]), doubling=False)
    stamps = {
        "sshd": ("auth.log", re.compile(r"^(\S+)")),
        "nginx-botsearch": ("access.log", re.compile(r"\[([^\]]+)\]")),
        "kem-portal": ("portal.jsonl", re.compile(r'"ts": (\d+)')),
    }
    from datetime import datetime

    lines = []
    for name, (file, pattern) in stamps.items():
        with (Path(folder) / file).open() as f:
            for line in f:
                text = pattern.search(line)[1]
                if name == "sshd":
                    ts = datetime.fromisoformat(text).timestamp()
                elif name == "kem-portal":
                    ts = int(text)
                else:
                    ts = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").timestamp()
                lines.append((int(ts), name, line.rstrip("\n")))
    lines.sort(key=lambda v: v[0])
    filters = {n: build(Path(source), n, Jail(n, bans), local[n]) for n in stamps}
    try:
        for ts, name, line in lines:
            MyTime.setTime(ts)
            filters[name].processLineAndAdd(line)
    finally:
        MyTime.setTime(None)
    for name, f in filters.items():
        print(f"  Fail2ban {name}: {f.failManager.getFailTotal():,} dòng khớp")
    return bans.log
