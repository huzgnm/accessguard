import asyncio, contextlib, json, logging, os, secrets, threading, time, urllib.request
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address
from typing import Literal
from urllib.parse import urlsplit
from collections import defaultdict, Counter, deque
from concurrent.futures import ThreadPoolExecutor
from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator
from sqlalchemy import select, delete, insert, func
from .db import ROOT, RUNTIME, EDGE, engine, meta, events, rules, audit, settings
from . import demo, alerts, auth
from .detection.model import assess, train
from .parsers.logs import parse

Mode = Literal["demo", "live"]
lock = threading.RLock()
pool = ThreadPoolExecutor(1)


def now():
    return int(time.time())


def rows(c, q):
    return [dict(v) for v in c.execute(q).mappings()]


def write_file(path, data):
    tmp = path.with_suffix(".tmp")
    value = json.dumps(data)
    if path.exists() and path.read_text() == value:
        return
    tmp.write_text(value)
    tmp.replace(path)


def history(c, mode, detail, actor="Quản trị viên"):
    c.execute(insert(audit).values(mode=mode, ts=now(), actor=actor, detail=detail))


def active(c, mode):
    return rows(
        c,
        select(rules)
        .where(rules.c.mode == mode, rules.c.until > now())
        .order_by(rules.c.id.desc()),
    )


def sync(c):
    ps = active(c, "live")
    trusted = {p["target"] for p in ps if p["kind"] == "trust"}
    write_file(
        EDGE / "policy.json",
        {
            "blocked": {
                p["target"]: p["until"]
                for p in ps
                if p["kind"] == "ip" and p["target"] not in trusted
            }
        },
    )


def expire(c):
    for p in rows(c, select(rules).where(rules.c.until <= now())):
        history(c, p["mode"], f"Hết hạn · {p['target']} · {p['reason']}", "Hệ thống")
        c.execute(delete(rules).where(rules.c.id == p["id"]))


def options(c):
    return {
        "threshold": 5,
        "limit": 60,
        "automatic": False,
        **{
            k: json.loads(v)
            for k, v in c.execute(select(settings)).all()
            if not k.startswith("_")
        },
    }


class Entry(BaseModel):
    source: Literal["proxy", "nginx", "ssh", "app"]
    ip: IPvAnyAddress
    site: str = Field("localhost", max_length=100, pattern=r"^[\w.:-]+$")
    method: str = Field("GET", max_length=20)
    path: str = Field("/", max_length=180)
    user: str = Field("", max_length=80)
    country: str = Field("", pattern="^([A-Z]{2})?$")
    status: int = Field(200, ge=100, le=599)
    decision: Literal["allow", "block", "challenge"] = "allow"
    ts: int = Field(default_factory=now, ge=0, le=2147483647)

    @field_validator("path")
    @classmethod
    def clean(cls, x):
        return x.split("?", 1)[0].split("#", 1)[0]


class Policy(BaseModel):
    kind: Literal["ip", "account", "trust"]
    target: str = Field(min_length=1, max_length=80)
    minutes: int = Field(15, ge=1, le=1440)
    reason: str = Field(min_length=2, max_length=120)

    @field_validator("target", "reason")
    @classmethod
    def strip(cls, value):
        if not value.strip():
            raise ValueError("Giá trị trống")
        return value.strip()


class Config(BaseModel):
    threshold: int = Field(ge=2, le=50)
    limit: int = Field(ge=10, le=10000)
    automatic: bool


def put(c, mode, p, actor="Quản trị viên"):
    target = p.target
    if p.kind != "account":
        try:
            target = str(ip_address(target))
        except ValueError:
            raise HTTPException(422, "Địa chỉ IP không hợp lệ")
    for old in active(c, mode):
        if target != old["target"]:
            continue
        if old["kind"] == p.kind:
            raise HTTPException(409, "Đã có chính sách cho đối tượng này")
        if {p.kind, old["kind"]} == {"ip", "trust"}:
            raise HTTPException(409, "Gỡ chính sách IP hiện có trước khi thay đổi")
    c.execute(
        insert(rules).values(
            mode=mode,
            kind=p.kind,
            target=target,
            reason=p.reason,
            created=now(),
            until=now() + p.minutes * 60,
            actor=actor,
        )
    )
    verb = {"ip": "Chặn IP", "trust": "Tin cậy IP", "account": "Khóa tài khoản"}[p.kind]
    history(c, mode, f"{verb} {target} · {p.minutes} phút · {p.reason}", actor)


def record(c, batch):
    if not batch:
        return
    cfg = options(c)
    ps = active(c, "live")
    trusted = {p["target"] for p in ps if p["kind"] == "trust"}
    denied = {p["target"] for p in ps if p["kind"] == "ip"}
    recent = defaultdict(deque)
    start = min(e.ts for e in batch) - 600
    for r in c.execute(
        select(events.c.ip, events.c.ts, events.c.status, events.c.source)
        .where(events.c.ts >= start, events.c.ip.in_({str(e.ip) for e in batch}))
        .order_by(events.c.ts)
    ):
        recent[r.ip].append((r.ts, r.status, r.source))
    entries = []
    for e in sorted(batch, key=lambda v: v.ts):
        ip = str(e.ip)
        window = recent[ip]
        window.append((e.ts, e.status, e.source))
        while window and window[0][0] < e.ts - 600:
            window.popleft()
        failures = sum(
            st == 401 and src in ("app", "ssh") and t <= e.ts for t, st, src in window
        )
        minute = [st for t, st, src in window if e.ts - 60 < t <= e.ts]
        off = (
            e.source in ("app", "ssh")
            and not 8
            <= datetime.fromtimestamp(e.ts, timezone(timedelta(hours=7))).hour
            < 18
        )
        risk, ml, reason = assess(
            len(minute),
            failures,
            minute.count(404),
            off,
            e.decision,
            cfg["threshold"],
            cfg["limit"],
        )
        if e.source == "app" and e.decision == "block":
            reason = "Khóa theo chính sách" if e.status == 403 else "Xác thực thất bại"
        if (
            cfg["automatic"]
            and ip not in trusted | denied
            and not e.ip.is_loopback
            and now() - 30 <= e.ts <= now()
            and (failures >= cfg["threshold"] or len(minute) > cfg["limit"])
        ):
            key = "_strikes:" + ip
            strikes = int(
                c.scalar(select(settings.c.value).where(settings.c.key == key)) or 0
            )
            c.execute(delete(settings).where(settings.c.key == key))
            c.execute(insert(settings).values(key=key, value=str(strikes + 1)))
            put(
                c,
                "live",
                Policy(
                    kind="ip",
                    target=ip,
                    reason=reason,
                    minutes=min(1440, 15 * 2 ** min(strikes, 7)),
                ),
                "Bộ luật",
            )
            denied.add(ip)
            if any(alerts.channels().values()):
                pool.submit(alerts.notify, f"KEMShield · {reason} · {ip}")
        entries.append(
            dict(
                **e.model_dump(exclude={"ip", "decision"}),
                ip=ip,
                action=e.decision,
                risk=risk,
                ml=ml,
                reason=reason,
            )
        )
    c.execute(insert(events), entries)


def upkeep():
    with lock, engine.begin() as c:
        expire(c)
        path = EDGE / "traffic.jsonl"
        if path.exists():
            stat = path.stat()
            key = "_cursor"
            inode, pos = json.loads(
                c.scalar(select(settings.c.value).where(settings.c.key == key))
                or "[0,0]"
            )
            if inode != stat.st_ino or pos > stat.st_size:
                pos = 0
            batch = []
            with path.open("rb") as f:
                f.seek(pos)
                for _ in range(1000):
                    line = f.readline()
                    if not line.endswith(b"\n"):
                        break
                    pos = f.tell()
                    try:
                        batch.append(Entry(**parse(line, "proxy")))
                    except (ValueError, TypeError):
                        logging.warning("Dòng proxy không hợp lệ")
            if batch:
                record(c, batch)
            if pos or batch:
                val = json.dumps([stat.st_ino, pos])
                if val != c.scalar(
                    select(settings.c.value).where(settings.c.key == key)
                ):
                    c.execute(delete(settings).where(settings.c.key == key))
                    c.execute(insert(settings).values(key=key, value=val))
        sync(c)


origin_online = False


def probe():
    global origin_online
    try:
        with urllib.request.urlopen("http://127.0.0.1:18082/health", timeout=2) as res:
            origin_online = res.status == 200 and b"Northwind Lab" in res.read(2048)
    except OSError:
        origin_online = False


async def monitor():
    while True:
        await asyncio.to_thread(probe)
        await asyncio.sleep(12)


async def ticker():
    while True:
        try:
            await asyncio.to_thread(upkeep)
        except Exception:
            logging.exception("Đọc log thất bại")
        await asyncio.sleep(1)


@contextlib.asynccontextmanager
async def lifespan(app):
    meta.create_all(engine)
    train()
    upkeep()
    monitor_task = asyncio.create_task(monitor()) if auth.profiles.exists() else None
    task = asyncio.create_task(ticker())
    yield
    if monitor_task:
        monitor_task.cancel()
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


app = FastAPI(
    title="KEMShield",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"]
)


@app.middleware("http")
async def local_only(request: Request, call_next):
    from fastapi.responses import JSONResponse

    if (
        request.method not in ("GET", "HEAD")
        and request.headers.get("x-kem") != "dashboard"
        and not request.url.path.startswith("/api/agent/")
    ):
        return JSONResponse({"detail": "Thiếu tiêu đề ứng dụng"}, 403)
    path = request.url.path
    if (
        path.startswith("/api/")
        and not path.startswith("/api/agent/")
        and path not in ("/api/session", "/api/login", "/api/health")
    ):
        who = auth.identify(request)
        if not who:
            return JSONResponse({"detail": "Vui lòng đăng nhập"}, 401)
        if (
            request.method not in ("GET", "HEAD")
            and who["role"] != "admin"
            and path != "/api/logout"
        ):
            return JSONResponse({"detail": "Cần quyền quản trị"}, 403)
        request.state.user = who["user"]
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'"
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


app.post("/api/login")(auth.login)
app.post("/api/logout")(auth.logout)


@app.get("/api/session")
def session(request: Request):
    return auth.identify(request) or {}


@app.get("/api/health")
def health():
    with engine.connect() as c:
        c.execute(select(1))
    return {"ready": True}


def check_agent(token):
    expected = os.getenv("KEM_AGENT_TOKEN", "")
    if not expected or not secrets.compare_digest(token.encode(), expected.encode()):
        raise HTTPException(403, "Agent chưa được xác thực")


@app.post("/api/agent/events")
def ingest(batch: list[Entry], x_agent_key: str = Header("")):
    check_agent(x_agent_key)
    if len(batch) > 1000:
        raise HTTPException(413, "Tối đa 1.000 sự kiện")
    if any(e.ts > now() + 30 for e in batch):
        raise HTTPException(422, "Thời gian không hợp lệ")
    with lock, engine.begin() as c:
        record(c, batch)
        sync(c)
    return {"received": len(batch)}


@app.get("/api/agent/decision")
def decision(ip: IPvAnyAddress, user: str = "", x_agent_key: str = Header("")):
    check_agent(x_agent_key)
    with engine.connect() as c:
        ps = active(c, "live")
    if any(p["kind"] == "trust" and p["target"] == str(ip) for p in ps):
        return {"allow": True}
    return {
        "allow": not any(
            (p["kind"] == "ip" and p["target"] == str(ip))
            or (p["kind"] == "account" and p["target"] == user)
            for p in ps
        )
    }


@app.post("/api/policies/{mode}")
def add(mode: Mode, p: Policy, request: Request):
    with lock, engine.begin() as c:
        put(c, mode, p, request.state.user)
        if mode == "live":
            sync(c)
    return {"ok": True}


@app.delete("/api/policies/{mode}/{pid}")
def remove(mode: Mode, pid: int, request: Request):
    with lock, engine.begin() as c:
        r = c.execute(
            select(rules).where(rules.c.mode == mode, rules.c.id == pid)
        ).first()
        if not r:
            raise HTTPException(404, "Không tìm thấy chính sách")
        c.execute(delete(rules).where(rules.c.id == pid))
        history(c, mode, f"Gỡ chính sách · {r.target} · {r.reason}", request.state.user)
        if mode == "live":
            sync(c)
    return {"ok": True}


@app.put("/api/config")
def save(config: Config, request: Request):
    with lock, engine.begin() as c:
        for k, v in config.model_dump().items():
            c.execute(delete(settings).where(settings.c.key == k))
            c.execute(insert(settings).values(key=k, value=json.dumps(v)))
        history(
            c,
            "live",
            f"Cập nhật bộ luật · {config.threshold} lỗi / 10 phút · {config.limit} lượt/phút · tự động {config.automatic}",
            request.state.user,
        )
    return {"ok": True}


def live(c, t, seconds, site):
    width = seconds // 60
    start = t - seconds + 1
    q = select(events).where(events.c.ts.between(start, t))
    if site:
        q = q.where(events.c.site == site)
    last = rows(c, q.order_by(events.c.ts.desc(), events.c.id.desc()).limit(100))
    series = [[start + i * width, 0, 0, 0] for i in range(60)]
    countries = Counter()
    sites = Counter()
    sub = q.subquery()
    group = [sub.c.ts, sub.c.action, sub.c.country, sub.c.site]
    for ts, action, cc, s, n in c.execute(
        select(*group, func.count()).group_by(*group)
    ):
        series[(ts - start) // width][
            {"allow": 1, "block": 2, "challenge": 3}[action]
        ] += n
        sites[s] += n
        if cc and action == "block":
            countries[cc] += n
    return series, last, countries, sites


@app.get("/api/overview")
def overview(mode: Mode = "demo", minutes: int = 15, site: str = ""):
    if minutes not in (5, 15, 60):
        raise HTTPException(422, "Khoảng thời gian không hợp lệ")
    t = now()
    with engine.connect() as c:
        ps = active(c, mode)
        if mode == "demo":
            series, items, countries, sites = demo.overview(t, minutes * 60, site, ps)
            domains = demo.SITES
        else:
            series, items, countries, sites = live(c, t, minutes * 60, site)
            domains = sorted(
                {"localhost", *c.scalars(select(events.c.site).distinct().limit(100))}
            )
        log = rows(
            c,
            select(audit)
            .where(audit.c.mode == mode)
            .order_by(audit.c.id.desc())
            .limit(100),
        )
        heartbeat = EDGE / "heartbeat"
        return dict(
            ts=t,
            series=series,
            items=items,
            countries=countries,
            sites=sites,
            domains=domains,
            policies=ps,
            audit=log,
            config=options(c),
            origin=origin_online,
            channels=alerts.channels(),
            gateway=heartbeat.exists() and t - heartbeat.stat().st_mtime < 4,
            dropped=(EDGE / "overflow").exists(),
            database=engine.dialect.name,
        )


if (ROOT / "dashboard/dist").exists():
    app.mount("/", StaticFiles(directory=ROOT / "dashboard/dist", html=True), name="ui")
