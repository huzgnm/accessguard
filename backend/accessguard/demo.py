"""Deterministic telemetry for display only. Never sends a request."""

from functools import lru_cache
from random import Random
from math import sin

COUNTRIES = [
    "US",
    "CN",
    "DE",
    "JP",
    "SG",
    "BR",
    "GB",
    "AU",
    "IN",
    "FR",
    "ZA",
    "KR",
    "CA",
    "ID",
    "AE",
    "NL",
]
SITES = ["portal.example", "api.example", "shop.example"]
WEIGHTS = [22, 16, 13, 11, 9, 6, 5, 4, 3, 3, 2, 2, 1, 1, 1, 1]


@lru_cache(maxsize=24000)
def bucket(ts, site):
    r = Random(str(ts) + site)
    factor = [0.51, 0.30, 0.19][SITES.index(site)]
    normal = round(
        factor * (660 + 130 * sin(ts / 29) + 75 * sin(ts / 8) + r.randrange(310))
    )
    burst = max(0, sin(ts / 47)) ** 10 + max(0, sin(ts / 19)) ** 18 * 0.5
    denied = round(factor * (76 + r.randrange(85) + burst * r.randint(390, 910)))
    check = round(factor * (48 + r.randrange(95) + burst * 145))
    return normal, denied, check


def sample(ts, site, idx):
    r = Random(str(ts) + site + str(idx))
    action = r.choices(["allow", "block", "challenge"], [63, 24, 13])[0]
    src = r.choices(["proxy", "nginx", "app", "ssh"], [79, 11, 7, 3])[0]
    cc = r.choices(COUNTRIES, WEIGHTS)[0]
    ip = r.choice(["192.0.2.", "203.0.113.", "198.51.100."]) + str(
        1 + COUNTRIES.index(cc) * 15 + r.randrange(15)
    )
    user = "user" + str(r.randrange(1, 51)) if src in ["app", "ssh"] else ""
    path = r.choice(
        ["/", "/products", "/v1/status", "/v1/search", "/dashboard", "/docs", "/about"]
    )
    if user:
        path = "/login" if src == "app" else "sshd"
    return dict(
        id=f"{ts}-{idx}",
        ts=ts,
        ip=ip,
        country=cc,
        source=src,
        site=site,
        user=user,
        path=path,
        method="SSH" if src == "ssh" else "POST" if user else "GET",
        action=action,
    )


@lru_cache(maxsize=2000)
def demo_row(ts, site, i):
    e = sample(ts, site, i)
    r = Random(ts + i)
    denied = e["action"] == "block"
    low, high, reason = {
        "allow": (4, 32, "Truy cập hợp lệ"),
        "challenge": (45, 62, "Xác minh trình duyệt"),
        "block": (80, 97, "Giới hạn tần suất L7"),
    }[e["action"]]
    if denied and e["user"]:
        reason = f"Dò mật khẩu: {r.randint(5, 11)} lần sai trong 10 phút"
    risk, ml = r.randint(low, high), r.randint(56, 74) if denied else r.randint(36, 52)
    return dict(**e, risk=risk, ml=ml, reason=reason)


def overview(now, seconds, site, policies):
    sites = [site] if site in SITES else SITES
    series = []
    width = seconds // 60
    end = now - now % width
    totals = {s: 0 for s in sites}
    by_country = {c: 0 for c in COUNTRIES}
    for t in range(end - seconds, end, width):
        a = b = c = 0
        for tick in range(t, t + width, 5):
            for s in sites:
                x, y, z = bucket(tick, s)
                a += x
                b += y
                c += z
                totals[s] += x + y + z
                by_country[
                    COUNTRIES[(tick // 5 + SITES.index(s) * 7) % len(COUNTRIES)]
                ] += y
        series.append([t, a, b, c])
    # Allocate the aggregate window across sources. Sample rows are separate.
    n = sum(by_country.values())
    counts = {c: int(n * w / sum(WEIGHTS)) for c, w in zip(COUNTRIES, WEIGHTS)}
    counts["US"] += n - sum(counts.values())
    rows = []
    for i in range(100):
        t = now - i // 2
        s = sites[(t + i) % len(sites)]
        e = demo_row(t, s, i % 2).copy()
        for p in policies:
            if p["kind"] == "trust" and p["target"] == e["ip"]:
                e.update(action="allow", reason="IP tin cậy")
                break
            if (p["kind"] == "ip" and p["target"] == e["ip"]) or (
                p["kind"] == "account" and p["target"] == e["user"]
            ):
                e.update(action="block", reason=p["reason"], risk=95)
        rows.append(e)
    return series, rows, counts, totals
