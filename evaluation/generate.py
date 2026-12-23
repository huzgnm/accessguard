"""Write labelled logs for a simulated company. No request is ever sent.

50 people in four roles work 21 days. The first 14 days contain normal traffic only.
The last 7 use a different seed and different habits, and mix attacks with legitimate
but unusual situations. Logs use the real nginx, sshd and portal formats so that the
collectors and Fail2ban read exactly the same lines.

Labels come from the attack tool's own record: an event is an attack when its address and
time fall inside a scenario. Nothing in the logs themselves marks an attack.
"""

import argparse, json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import Random
from urllib.parse import quote, quote_plus

TZ = timezone(timedelta(hours=7))
START = datetime(2026, 11, 16, tzinfo=TZ)
TRAIN_DAYS, TEST_DAYS = 14, 7
ROLES = {
    # role: (people, pages per hour, pages)
    "office": (24, 14, ["/", "/tickets", "/tickets/{n}", "/news", "/news/{n}", "/calendar", "/files/{n}", "/search?q={q}"]),
    "sales": (13, 20, ["/", "/customers", "/customers/{n}", "/orders", "/orders/{n}", "/reports/sales", "/search?q={q}"]),
    "engineer": (8, 11, ["/", "/tickets", "/tickets/{n}", "/wiki", "/wiki/{n}", "/admin/status", "/search?q={q}"]),
    "manager": (5, 9, ["/", "/reports", "/reports/{n}", "/export/monthly", "/calendar", "/admin/users", "/search?q={q}"]),
}  # fmt: skip
# Several harmless searches look a little like SQL or markup on purpose.
QUERIES = [
    "bảng lương", "hợp đồng 2026", "O'Brien", "select phòng họp", "union công đoàn",
    "drop table tennis", "a < b", "nghỉ phép", "báo cáo quý 4", "C++ or Java", "1 or 2 ngày",
    "script họp tuần", "../", "order by ngày", "máy in tầng 3", "don't or won't",
]  # fmt: skip
ASSETS = ["/static/app.css", "/static/app.js", "/api/notifications", "/static/logo.svg"]
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/142.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/19.0 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]
SCAN = [
    "/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/xmlrpc.php", "/config.php",
    "/backup.sql", "/server-status", "/cgi-bin/test.cgi", "/actuator/env", "/admin.php",
]  # fmt: skip
WORDS = "backup old test dev api v1 v2 private data upload uploads images tmp log logs db sql user users login2 portal staging beta secret keys docs doc include inc lib src app assets js css shop store blog forum mail webmail cpanel console debug info status health metrics report hidden internal intranet hr finance payroll".split()
PAYLOADS = [
    "' OR '1'='1", "1' UNION SELECT username,password FROM users--", "1 AND 1=1", "1;DROP TABLE users",
    "' AND SLEEP(5)--", "1' ORDER BY 5--", "%27%20or%201%3D1--", "1/**/UNION/**/SELECT/**/1,2",
    "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "<svg onload=alert(1)>",
    "javascript:alert(1)", "../../../../etc/passwd", "..%2f..%2f..%2fetc%2fshadow",
    "php://filter/convert.base64-encode/resource=index", "admin'--", "1' AND '1'='2",
    # Two payloads outside the signature list keep the evaluation honest.
    "1 && 1", "{{7*7}}",
]  # fmt: skip


class Company:
    def __init__(self, folder, seed):
        self.out, self.seed = Path(folder), seed
        self.lines = {"nginx": [], "ssh": [], "app": []}
        self.scenarios = []
        self.people = self.hire(Random(149))  # the same staff in both periods
        self.addresses = iter(
            f"198.{18 + i // 62500}.{i // 250 % 250}.{1 + i % 250}"
            for i in range(125000)
        )

    def hire(self, r):
        people = []
        for role, (count, pace, pages) in ROLES.items():
            for _ in range(count):
                n = len(people) + 1
                people.append(dict(
                    user=f"nv{n:02}", role=role, pace=pace * r.uniform(0.6, 1.5),
                    pages=r.sample(pages, r.randint(4, len(pages))) + ["/"],
                    # Eight people share the address of a branch office.
                    office="192.0.2.200" if n % 6 == 0 else f"10.10.{1 + n // 20}.{10 + n}",
                    home=f"198.51.100.{n}", phone=f"198.51.100.{100 + n}" if r.random() < 0.6 else None,
                    begin=8 * 60 + r.gauss(0, 12), end=17.5 * 60 + r.gauss(0, 15),
                    late=r.random() < 0.15, agent=r.choice(BROWSERS), sloppy=r.uniform(0.6, 1.4),
                ))  # fmt: skip
        return people

    # Log writers

    def web(self, t, ip, target, status=200, method="GET", agent="-", size=1800):
        stamp = datetime.fromtimestamp(int(t), TZ).strftime("%d/%b/%Y:%H:%M:%S +0700")
        self.lines["nginx"].append(
            (t, f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} {size} "-" "{agent}"')
        )  # fmt: skip

    def login(self, t, ip, user, ok, country="VN", agent="-"):
        status = 200 if ok else 401
        self.web(t, ip, "/login", 303 if ok else 200, "POST", agent)
        self.lines["app"].append((t, json.dumps(dict(
            ts=int(t), ip=ip, method="POST", path="/login", user=user, status=status,
            site="portal.example", country=country, decision="allow" if ok else "block",
        ))))  # fmt: skip

    def ssh(self, t, ip, user, ok, valid=True, port=50000):
        stamp = datetime.fromtimestamp(t, TZ).isoformat(timespec="microseconds")
        name = user if valid else "invalid user " + user
        word = "Accepted" if ok else "Failed"
        self.lines["ssh"].append(
            (t, f"{stamp} gateway sshd[{1000 + port % 9000}]: {word} password for {name} from {ip} port {port} ssh2")
        )  # fmt: skip

    # Normal behaviour

    def browse(self, r, p, ip, begin, end, pace=None, pages=None):
        t, pace = begin, pace or p["pace"]
        while t < end:
            page = r.choice(pages or p["pages"])
            page = page.replace("{n}", str(r.randint(1, 400))).replace(
                "{q}", quote_plus(r.choice(QUERIES))
            )
            self.web(t, ip, page, 404 if r.random() < 0.008 else 200, agent=p["agent"])
            for asset in r.sample(ASSETS, r.choice([0, 0, 1, 1, 2])):
                self.web(t + r.uniform(0.1, 1), ip, asset, r.choice([200, 304]), agent=p["agent"])  # fmt: skip
            # Think time is long-tailed: bursts of clicks, then a pause.
            t += max(1.5, r.lognormvariate(0, 1.1) * 3600 / pace / 1.83)

    def sign_in(self, r, p, ip, t, rate, country="VN"):
        """About `rate` of sign-ins mistype once or twice before succeeding."""
        if r.random() < rate * p["sloppy"]:
            for _ in range(r.choice([1, 1, 2])):
                self.login(t, ip, p["user"], False, country, p["agent"])
                t += r.uniform(4, 25)
        self.login(t, ip, p["user"], True, country, p["agent"])
        return t + r.uniform(1, 4)

    def workday(self, r, p, day, habits):
        base = day.timestamp()
        begin = base + 60 * (p["begin"] + r.gauss(habits["shift"], 9))
        end = base + 60 * (p["end"] + r.gauss(habits["shift"], 14))
        lunch = base + 60 * r.uniform(11.6 * 60, 12.4 * 60)
        if r.random() < 0.04:
            return
        ip = p["home"] if r.random() < habits["remote"] else p["office"]
        pace = p["pace"] * habits["pace"]
        for a, b in [(begin, lunch), (lunch + r.uniform(2400, 4500), end)]:
            self.browse(r, p, ip, self.sign_in(r, p, ip, a, habits["typo"]), b, pace)
        if p["phone"] and r.random() < 0.35:
            t = lunch + r.uniform(0, 2400)
            self.browse(r, p, p["phone"], self.sign_in(r, p, p["phone"], t, habits["typo"]), t + r.uniform(120, 900), pace)  # fmt: skip
        if p["late"] and r.random() < 0.4:
            t = base + 3600 * r.uniform(19.2, 21.5)
            self.browse(r, p, p["home"], self.sign_in(r, p, p["home"], t, habits["typo"]), t + r.uniform(1200, 5400), pace * 0.7)  # fmt: skip
        if p["role"] == "engineer":
            for _ in range(r.randint(1, 5)):
                t = r.uniform(begin, end)
                if r.random() < habits["typo"]:
                    self.ssh(t - r.uniform(5, 15), ip, p["user"], False, port=r.randint(30000, 60000))  # fmt: skip
                self.ssh(t, ip, p["user"], True, port=r.randint(30000, 60000))

    def unusual(self, r, days):
        """Legitimate situations that differ from the training period."""
        for p, country in zip(r.sample(self.people, 5), ["SG", "JP", "VN", "TH", "VN"]):
            ip = next(self.addresses)
            for day in r.sample(days, 2):  # business trip
                t = day.timestamp() + 3600 * r.uniform(8, 10)
                self.browse(r, p, ip, self.sign_in(r, p, ip, t, 0.1, country), t + 3600 * r.uniform(2, 6))  # fmt: skip
        for p in r.sample(self.people, 6):  # forgotten password
            t = r.choice(days).timestamp() + 3600 * r.uniform(8, 16)
            ip = r.choice([p["office"], p["home"]])
            for _ in range(r.randint(3, 7)):
                self.login(t, ip, p["user"], False, agent=p["agent"])
                t += r.uniform(12, 50)
            self.web(t, ip, "/forgot-password", method="POST", agent=p["agent"])
            t += r.uniform(60, 240)
            self.login(t, ip, p["user"], True, agent=p["agent"])
            self.browse(r, p, ip, t + 3, t + 1800)
        for p in r.sample(self.people, 5):  # night shift from home
            t = r.choice(days).timestamp() + 3600 * r.uniform(22, 24)
            self.browse(r, p, p["home"], self.sign_in(r, p, p["home"], t, 0.05), t + 3600 * r.uniform(1, 3))  # fmt: skip
        for p in r.sample(self.people, 4):  # new home connection
            ip = next(self.addresses)
            t = r.choice(days).timestamp() + 3600 * r.uniform(19, 22)
            self.browse(r, p, ip, self.sign_in(r, p, ip, t, 0.05), t + 3600 * r.uniform(0.5, 2))  # fmt: skip
        for p in r.sample(self.people, 4):  # month-end export
            t = r.choice(days).timestamp() + 3600 * r.uniform(9, 16)
            self.browse(
                r, p, p["office"], t, t + 900, 1500, ["/export/{n}", "/reports/{n}"]
            )

    # Attacks

    def scenario(self, kind, ips, begin, end, **extra):
        self.scenarios.append(dict(
            id=len(self.scenarios) + 1, kind=kind, ips=sorted(ips),
            start=int(begin), end=int(end) + 1, **extra,
        ))  # fmt: skip

    def attack(self, r, kind, t):
        begin, users = t, [p["user"] for p in self.people]
        ip = next(self.addresses)
        ips, extra = [ip], {}
        agent = r.choice(BROWSERS + ["python-requests/2.32", "sqlmap/1.8", "Hydra"])
        country = r.choice(["CN", "RU", "US", "BR", "NL"])
        if kind == "brute_force_web":
            extra["account"] = victim = r.choice(users)
            for _ in range(r.randint(60, 180)):
                self.login(t, ip, victim, False, country, agent)
                t += r.uniform(0.8, 3.5)
        elif kind == "brute_force_ssh":
            for _ in range(r.randint(60, 200)):
                user = r.choice(
                    ["root", "admin", "ubuntu", "oracle", "git", r.choice(users)]
                )
                self.ssh(
                    t,
                    ip,
                    user,
                    False,
                    user in users + ["root"],
                    r.randint(30000, 60000),
                )
                t += r.uniform(0.7, 4)
        elif kind == "brute_force_slow":
            extra["account"] = victim = r.choice(users)
            for _ in range(r.randint(25, 40)):  # at most 4 failures in 10 minutes
                self.login(t, ip, victim, False, country, agent)
                t += r.uniform(155, 260)
        elif kind == "password_spraying":
            for user in r.sample(users, 40):
                self.login(t, ip, user, False, country, agent)
                t += r.uniform(2, 7)
        elif kind == "password_spraying_slow":
            for user in r.sample(users, 30):  # stays under 5 failures in 10 minutes
                self.login(t, ip, user, False, country, agent)
                t += r.uniform(155, 260)
        elif kind == "distributed_brute_force":
            extra["account"] = victim = r.choice(users)
            ips = [next(self.addresses) for _ in range(r.randint(25, 45))]
            tries = ips * 3
            r.shuffle(tries)
            for source in tries:
                self.login(
                    t, source, victim, False, r.choice(["CN", "RU", "US", "IN"]), agent
                )
                t += r.uniform(0.8, 6)
        elif kind == "credential_stuffing":
            ips = [next(self.addresses) for _ in range(r.randint(60, 100))]
            tries = ips * 2
            r.shuffle(tries)
            for source in tries:
                user = (
                    r.choice(users) if r.random() < 0.4 else f"mail{r.randint(1, 9999)}"
                )
                self.login(
                    t, source, user, False, r.choice(["CN", "RU", "US", "IN"]), agent
                )
                t += r.uniform(0.3, 3)
        elif kind == "directory_scan":
            names = SCAN + [
                "/" + w + r.choice(["", "/", ".php", ".zip"]) for w in WORDS
            ]
            for path in r.sample(names, len(names)):
                self.web(t, ip, path, r.choice([404] * 12 + [403, 301]), agent=agent)
                t += r.uniform(0.1, 1.2)
        elif kind == "web_injection":
            for _ in range(r.randint(20, 45)):
                target = r.choice(
                    ["/search?q=", "/tickets?id=", "/news?page=", "/files?name="]
                )
                payload = r.choice(PAYLOADS)
                value = payload if "%2" in payload else r.choice([quote, quote_plus])(payload, safe="")  # fmt: skip
                self.web(
                    t, ip, target + value, r.choice([200, 200, 400, 500]), agent=agent
                )
                t += r.uniform(0.6, 8)
        elif kind == "request_flood":
            for _ in range(r.randint(500, 1200)):
                self.web(
                    t,
                    ip,
                    r.choice(["/", "/login", "/news", "/search?q=a"]),
                    agent=agent,
                )
                t += r.uniform(0.03, 0.25)
        elif kind == "account_takeover":
            # The password is already right, so nothing fails. Some intruders come from
            # the same country, in office hours, or collect documents at a human pace.
            extra["account"] = user = r.choice(users)
            country = r.choice([country, country, "VN"])
            slow = r.choice([1, 1, 4])
            self.login(t, ip, user, True, country, agent)
            for _ in range(r.randint(80, 200) // slow):
                t += r.uniform(0.8, 4) * slow
                page = r.choice(["/files/", "/reports/", "/customers/", "/export/"])
                self.web(t, ip, page + str(r.randint(1, 900)), agent=agent)
        elif kind == "lockout_abuse":
            # Three addresses fail on purpose while the owner signs in from the office.
            person = r.choice(self.people)
            extra["account"] = person["user"]
            ips = [next(self.addresses) for _ in range(3)]
            for i in range(r.randint(60, 120)):
                self.login(t, ips[i % 3], person["user"], False, country, agent)
                t += r.uniform(2, 8)
            extra["owner"] = dict(ip=person["office"], ts=int((begin + t) / 2))
            self.login((begin + t) / 2, person["office"], person["user"], True, agent=person["agent"])  # fmt: skip
        self.scenario(kind, ips, begin, t, **extra)

    KINDS = [
        "brute_force_web", "brute_force_ssh", "brute_force_slow", "password_spraying", "password_spraying_slow",
        "distributed_brute_force", "credential_stuffing", "directory_scan", "web_injection",
        "request_flood", "account_takeover", "lockout_abuse",
    ]  # fmt: skip

    def run(self, repeats=8):
        days, day = [], START
        while len(days) < TRAIN_DAYS + TEST_DAYS:
            if day.weekday() != 6:
                days.append(day)
            day += timedelta(days=1)
        r = Random(self.seed)
        train = dict(shift=0, remote=0.12, pace=1.0, typo=0.03)
        test = dict(shift=6, remote=0.2, pace=1.15, typo=0.035)
        for i, day in enumerate(days):
            if i == TRAIN_DAYS:
                self.write("train")
                r = Random(self.seed * 7919 + 1)
            for p in self.people:
                self.workday(r, p, day, train if i < TRAIN_DAYS else test)
        later = days[TRAIN_DAYS:]
        self.unusual(r, later)
        for kind in self.KINDS:
            for _ in range(repeats):
                self.attack(
                    r, kind, r.choice(later).timestamp() + 3600 * r.uniform(0, 22)
                )
        self.write("test")

    def write(self, name):
        folder = self.out / name
        folder.mkdir(parents=True, exist_ok=True)
        for source, file in [("nginx", "access.log"), ("ssh", "auth.log"), ("app", "portal.jsonl")]:  # fmt: skip
            lines = sorted(self.lines[source], key=lambda v: v[0])
            (folder / file).write_text("".join(line + "\n" for _, line in lines))
            print(f"{name}/{file}: {len(lines):,} dòng")
            self.lines[source] = []
        (folder / "attacks.json").write_text(json.dumps(self.scenarios, indent=1))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("folder", type=Path)
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    Company(a.folder, a.seed).run()
