"""Sliding-window rules plus an Isolation Forest, shared by the API and the evaluation.

The engine keeps its state in memory and reads time only from events, so a replayed log
gives the same decisions as live traffic. It never blocks anything by itself. It returns
the bans it recommends and the caller applies them.
"""

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from .signatures import LABELS
from . import model

LOCAL = timezone(timedelta(hours=7))
SHORT, HOUR = 600, 3600
# An address becomes familiar once a successful login is this old. An intruder who has
# just guessed a password therefore cannot vouch for their own address.
MATURE = 12 * HOUR
SESSION = 8 * HOUR
CAP = 12000
SENSITIVE = ("/admin", "/export", "/files", "/reports")
BLOCK_RISK = 80
# Rules an operator can switch off. The dashboard shows the same names.
RULES = (
    "guess", "slow", "spray", "spread", "stuffing",
    "scan", "signature", "rate", "admin", "model",
)  # fmt: skip


class Tally:
    """Count events and distinct keys over a time span in O(1) per event."""

    __slots__ = ("span", "items", "keys", "fired")

    def __init__(self, span):
        self.span, self.items, self.keys = span, deque(), Counter()
        self.fired = False

    def _drop(self):
        key = self.items.popleft()[1]
        self.keys[key] -= 1
        if not self.keys[key]:
            del self.keys[key]

    def add(self, ts, key):
        self.items.append((ts, key))
        self.keys[key] += 1
        if len(self.items) > CAP:
            self._drop()

    def trim(self, ts):
        while self.items and self.items[0][0] <= ts - self.span:
            self._drop()

    def forget(self, key):
        if key in self.keys:
            self.items = deque(i for i in self.items if i[1] != key)
            del self.keys[key]

    def newly(self, active, ip):
        """Name every address when a rule starts to match, then only the current one.

        Repeating the whole list per event would let a large botnet slow the engine.
        """
        first, self.fired = active and not self.fired, active
        return list(self.keys) if first else [ip] if active else []

    @property
    def total(self):
        return len(self.items)

    @property
    def distinct(self):
        return len(self.keys)


class Client:
    """Recent activity of one address."""

    __slots__ = (
        "last", "minute", "volume", "paths", "missing", "fails", "web", "accounts",
        "sensitive", "signals", "probes", "admin", "since", "soft", "user",
    )  # fmt: skip

    def __init__(self):
        self.last = 0
        self.minute = Tally(60)  # by source
        self.volume = Tally(SHORT)  # by source
        self.paths = Tally(SHORT)
        self.missing = Tally(SHORT)  # 404 by path
        self.fails = Tally(SHORT)  # failed logins by account
        self.web = Tally(SHORT)  # 401 seen only by nginx
        self.accounts = Tally(HOUR)  # failed logins by account, slow spraying
        self.sensitive = Tally(SHORT)
        self.signals = Tally(SHORT)
        self.probes = Tally(SHORT)
        self.admin = Tally(SHORT)
        self.since = self.soft = 0
        self.user = ""

    def trim(self, ts):
        for name in (
            "minute", "volume", "paths", "missing", "fails", "web", "accounts",
            "sensitive", "signals", "probes", "admin",
        ):  # fmt: skip
            tally = getattr(self, name)
            if tally.items:
                tally.trim(ts)
        if self.soft and ts - self.since > SESSION:
            self.soft, self.user = 0, ""


@dataclass(slots=True)
class Verdict:
    risk: int = 0
    ml: int = 0
    reason: str = "Truy cập hợp lệ"
    bans: list = field(default_factory=list)  # (kind, target, reason)
    vector: tuple = ()
    soft: int = 0
    user: str = ""

    def raise_to(self, risk, reason):
        if risk > self.risk:
            self.risk, self.reason = risk, reason


def busy(tally):
    """nginx and the gateway may both log one request, so never add the sources."""
    return max(tally.keys.values(), default=0)


def off_hours(ts):
    t = datetime.fromtimestamp(ts, LOCAL)
    return t.weekday() == 6 or not 7 <= t.hour < 19


class Engine:
    def __init__(self, threshold=5, limit=60, use_model=True):
        self.threshold, self.limit, self.use_model = threshold, limit, use_model
        self.clients = {}
        self.targets = {}  # account -> failures from unfamiliar addresses
        self.swarm = Tally(SHORT)  # unfamiliar failing addresses, all accounts
        self.victims = Tally(SHORT)
        self.familiar = {}  # account -> {ip: [first, last, count, country]}
        self.homes = {}  # ip -> first successful login by anyone
        self.dirty = set()
        self.swept = 0
        self.off = set()

    # Familiar addresses

    def remember(self, user, ip, first, last, count, country):
        self.familiar.setdefault(user, {})[ip] = [first, last, count, country]
        self.homes[ip] = min(first, self.homes.get(ip, first))

    def known(self, user, ip, ts):
        seen = self.familiar.get(user, {}).get(ip)
        return bool(seen and ts - seen[0] >= MATURE)

    def learned(self, user, ts):
        """An account with no mature history cannot have an unusual address yet."""
        return any(ts - v[0] >= MATURE for v in self.familiar.get(user, {}).values())

    def resident(self, ip, ts):
        return ip in self.homes and ts - self.homes[ip] >= MATURE

    def pardon(self, kind, target):
        """An operator lifted a block, so start counting from zero."""
        if kind == "ip":
            self.clients.pop(target, None)
            self.swarm.forget(target)
        else:
            self.targets.pop(target, None)

    def _login(self, e, ip, c, v, off):
        known = self.known(e.user, ip, e.ts)
        soft = 0
        if not known and self.learned(e.user, e.ts):
            places = {
                s[3] for s in self.familiar[e.user].values() if e.ts - s[0] >= MATURE
            }
            abroad = bool(e.country and any(places) and e.country not in places)
            guessed = c.fails.keys.get(e.user, 0) >= 3
            soft = 25 + 25 * abroad + 10 * off + 20 * guessed
            v.raise_to(
                soft + 15,
                "Đăng nhập từ quốc gia lạ" if abroad else "Đăng nhập từ IP lạ",
            )
        elif off:
            v.raise_to(40, "Đăng nhập ngoài giờ")
        c.soft, c.user, c.since = soft, e.user, e.ts
        if e.user in c.fails.keys:
            # Mistyped, then correct on the same account: a person, not a swarm member.
            self.swarm.forget(ip)
        seen = self.familiar.setdefault(e.user, {}).setdefault(
            ip, [e.ts, e.ts, 0, e.country]
        )
        seen[0], seen[1] = min(seen[0], e.ts), max(seen[1], e.ts)
        seen[2] += 1
        seen[3] = e.country or seen[3]
        self.homes[ip] = min(e.ts, self.homes.get(ip, e.ts))
        self.dirty.add((e.user, ip))

    def _failure(self, e, ip, c, v, resident):
        c.fails.add(e.ts, e.user)
        c.accounts.add(e.ts, e.user)
        v.raise_to(min(60, 20 + 8 * c.fails.total), "Xác thực thất bại")
        if self.known(e.user, ip, e.ts):
            return
        t = self.targets.get(e.user)
        if t is None:
            t = self.targets[e.user] = Tally(SHORT)
        t.trim(e.ts)
        t.add(e.ts, ip)
        # The brute-force threshold applies per account as well as per address, so
        # rotating a few addresses does not buy extra guesses.
        on = "spread" not in self.off
        shared = on and t.distinct >= 2 and t.total >= self.threshold
        if shared or (on and t.total >= 2 * self.threshold):
            reason = f"Tấn công phân tán vào một tài khoản: {t.distinct} IP"
            if self.learned(e.user, e.ts):
                v.bans.append(("account", e.user, reason))
            if shared:
                v.raise_to(90, reason)
        else:
            reason = ""
        v.bans += [
            ("ip", i, reason) for i in t.newly(shared, ip) if not self.resident(i, e.ts)
        ]
        if resident:
            return
        self.swarm.add(e.ts, ip)
        self.victims.add(e.ts, e.user)
        self.swarm.trim(e.ts)
        self.victims.trim(e.ts)
        stuffing = (
            "stuffing" not in self.off
            and self.swarm.distinct >= 3 * self.threshold
            and self.victims.distinct >= 2 * self.threshold
        )
        reason = f"Nhồi thông tin đăng nhập từ {self.swarm.distinct} IP"
        if stuffing:
            v.raise_to(90, reason)
        v.bans += [("ip", i, reason) for i in self.swarm.newly(stuffing, ip)]

    def observe(self, e, ip):
        """Update the windows with one event and apply every rule."""
        c = self.clients.get(ip)
        if c is None:
            c = self.clients[ip] = Client()
        ts = c.last = max(c.last, e.ts)
        c.trim(ts)
        v = Verdict()
        off = off_hours(e.ts)
        login = e.source in ("app", "ssh")
        resident = self.resident(ip, ts)
        # Shared office addresses carry several people, so they get twice the room.
        room = 2 if resident else 1
        c.minute.add(e.ts, e.source)
        c.volume.add(e.ts, e.source)
        c.paths.add(e.ts, e.path)
        if e.path.startswith(SENSITIVE):
            c.sensitive.add(e.ts, e.path)
        if e.status == 404:
            c.missing.add(e.ts, e.path)
        if e.source == "nginx" and e.status == 401:
            c.web.add(e.ts, e.path)

        if e.decision == "challenge":
            v.raise_to(30, "Xác minh trình duyệt")
        if e.decision == "block" and e.source != "app":
            v.raise_to(90, "Chặn tại proxy")
        if login and e.status == 403:
            v.raise_to(75, "Từ chối theo chính sách")
        if login and e.status == 401:
            self._failure(e, ip, c, v, resident)
        elif login and e.status < 400 and e.user and e.path in ("/login", "sshd"):
            self._login(e, ip, c, v, off)

        def ban(rule, risk, reason):
            if rule in self.off:
                return
            v.raise_to(risk, reason)
            v.bans.append(("ip", ip, reason))

        # Each rule runs only on the kind of event it counts. Otherwise a normal page
        # view would renew a block for failures that were already punished.
        if e.status == 401:
            failures = max(c.fails.total, c.web.total)
            if c.accounts.total >= 2 * room * self.threshold:
                ban("slow", 87, f"Dò mật khẩu chậm: {c.accounts.total} lần sai trong 1 giờ")
            if failures >= room * self.threshold:
                ban("guess", 88, f"Dò mật khẩu: {failures} lần sai trong 10 phút")
            if c.accounts.distinct >= room * self.threshold:
                ban("spray", 89, f"Rải mật khẩu: {c.accounts.distinct} tài khoản trong 1 giờ")
        if e.signal in ("sqli", "xss", "traversal"):
            c.signals.add(e.ts, e.source)
            v.raise_to(70, "Mẫu tấn công " + LABELS[e.signal])
            if busy(c.signals) >= 2:
                ban("signature", 92, "Mẫu tấn công " + LABELS[e.signal])
        if e.signal == "probe":
            c.probes.add(e.ts, e.path)
            v.raise_to(55, LABELS["probe"])
        if (e.signal == "probe" and c.probes.distinct >= 3) or (
            e.status == 404 and c.missing.distinct >= room * 15
        ):
            found = c.missing.distinct >= room * 15
            what = f"{c.missing.distinct} lỗi 404" if found else f"{c.probes.distinct} tệp nhạy cảm"
            ban("scan", 86, "Dò quét đường dẫn: " + what)
        if busy(c.minute) > room * self.limit:
            ban("rate", 84, f"Vượt giới hạn tần suất: {busy(c.minute)} yêu cầu/phút")
        if e.path.startswith("/admin") and not resident:
            v.raise_to(60, "Truy cập trang quản trị từ IP lạ")
            if e.status in (401, 403, 404):
                c.admin.add(e.ts, e.source)
                if busy(c.admin) >= 3:
                    ban("admin", 85, "Dò trang quản trị từ IP lạ")
        v.vector = (
            busy(c.minute), busy(c.volume), c.paths.distinct, c.missing.total,
            c.fails.total, c.fails.distinct, c.sensitive.total, int(off),
        )  # fmt: skip
        v.soft, v.user = c.soft, c.user
        if ts - self.swept > SHORT:
            self.sweep(ts)
        return v

    def process(self, batch):
        """Score a batch. The forest is called once for all rows, which keeps it cheap."""
        out = [self.observe(e, str(e.ip)) for e in batch]
        if not self.use_model:
            return out
        scores, cutoff = model.score([v.vector for v in out])
        for e, v, s in zip(batch, out, scores):
            v.ml = round(100 * s)
            if s < cutoff or "model" in self.off:
                continue
            # An odd pattern alone is a hint. It blocks only together with an
            # unfamiliar address, country or hour for the signed-in account.
            total = v.soft + 40
            if v.soft and total >= BLOCK_RISK:
                reason = f"Hành vi bất thường của tài khoản {v.user}"[:120]
                v.raise_to(min(95, total), reason)
                v.bans.append(("ip", str(e.ip), reason))
            else:
                v.raise_to(min(74, max(50, total)), "Hành vi bất thường")
        return out

    def sweep(self, ts):
        """Forget idle addresses and stale accounts to bound memory."""
        self.swept = ts
        self.clients = {
            ip: c
            for ip, c in self.clients.items()
            if ts - c.last < HOUR or (c.soft and ts - c.since < SESSION)
        }
        for t in self.targets.values():
            t.trim(ts)
        self.targets = {u: t for u, t in self.targets.items() if t.items}
        self.swarm.trim(ts)
        self.victims.trim(ts)
