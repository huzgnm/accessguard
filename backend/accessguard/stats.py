"""Read-only figures for the dashboard."""

import os, time
from datetime import datetime
from zoneinfo import ZoneInfo
from fastapi import APIRouter, HTTPException
from sqlalchemy import and_, case, func, or_, select
from .db import engine, events
from .schema import now

router = APIRouter()
RANGES = (5, 15, 60, 1440, 10080)
E = events.c
denied = E.action == "block"
# An attack was stopped at the gateway or recognised by a module.
attack = or_(denied, E.signal != "")


def scope(start, end, site=""):
    found = [E.ts.between(start, end)]
    return found + [E.site == site] if site else found


def count(test):
    return func.coalesce(func.sum(case((test, 1), else_=0)), 0)


def top(c, where, *columns, n=8):
    total = func.count()
    q = select(*columns, total).where(*where).group_by(*columns)
    return [list(r) for r in c.execute(q.order_by(total.desc(), columns[0]).limit(n))]


def figures(c, t, seconds, site):
    where = scope(t - seconds + 1, t, site)
    passed = E.action == "allow"
    row = c.execute(
        select(
            func.count(),
            count(denied),
            count(E.action == "challenge"),
            func.count(E.ip.distinct()),
            func.count(case((denied, E.ip)).distinct()),
            count(and_(passed, E.status.between(400, 499))),
            count(and_(passed, E.status >= 500)),
        ).where(*where)
    ).one()
    names = ("requests", "blocked", "challenged", "visitors", "attackers", "errors4", "errors5")
    pulse = [0] * 60
    recent = scope(t - 59, t, site)
    for ts, n in c.execute(select(E.ts, func.count()).where(*recent).group_by(E.ts)):
        pulse[ts - t + 59] = n
    bad = [*where, denied]
    return {
        "totals": dict(zip(names, row)),
        "pulse": pulse,
        "origins": dict(top(c, [*where, E.country != ""], E.country, n=250)),
        "kinds": dict(top(c, [*where, E.signal != ""], E.signal, n=30)),
        "attackers": top(c, bad, E.ip, E.country),
        "targets": top(c, bad, E.site, E.path),
        "causes": top(c, bad, E.reason),
    }


def midnight():
    zone = ZoneInfo(os.getenv("KEM_LOG_TZ", "Asia/Ho_Chi_Minh"))
    day = datetime.fromtimestamp(time.time(), zone)
    return int(day.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())


def today(c):
    """Requests and blocks since midnight, by website and by operator rule."""
    where = [E.ts >= midnight()]
    q = select(E.site, func.count(), count(denied)).where(*where).group_by(E.site)
    found = {site: [n, b] for site, n, b in c.execute(q)}
    named = [*where, E.reason.startswith("Luật tùy chỉnh · ")]
    hits = {r.split(" · ", 1)[1]: n for r, n in top(c, named, E.reason, n=200)}
    return found, hits


@router.get("/api/attacks")
def attacks(minutes: int = 1440, ip: str = "", site: str = "", signal: str = ""):
    if minutes not in RANGES:
        raise HTTPException(422, "Khoảng thời gian không hợp lệ")
    t = now()
    where = [*scope(t - minutes * 60 + 1, t, site), attack]
    if ip:
        where.append(E.ip.startswith(ip.strip()[:45], autoescape=True))
    if signal:
        where.append(E.signal == signal)
    key = (E.ip, E.country, E.site)
    last = func.max(E.ts)
    with engine.connect() as c:
        groups = c.execute(
            select(*key, func.count(), count(denied), func.min(E.ts), last)
            .where(*where).group_by(*key).order_by(last.desc(), E.ip).limit(100)
        ).all()  # fmt: skip
        kinds = {}
        if groups:
            pairs = [*where, E.ip.in_({g.ip for g in groups})]
            for g in c.execute(select(E.ip, E.site, E.reason).where(*pairs).distinct().limit(1000)):
                kinds.setdefault((g.ip, g.site), []).append(g.reason)
        logs = c.execute(
            select(events).where(*where).order_by(E.ts.desc(), E.id.desc()).limit(200)
        ).mappings()
        return {
            "groups": [
                dict(ip=g[0], country=g[1], site=g[2], count=g[3], blocked=g[4],
                     first=g[5], last=g[6], reasons=sorted(kinds.get((g[0], g[2]), []))[:4])
                for g in groups
            ],
            "logs": [dict(r) for r in logs],
        }  # fmt: skip
