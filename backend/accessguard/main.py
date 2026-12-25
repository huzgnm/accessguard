import asyncio, contextlib, json, logging, os, secrets, threading, urllib.request
from ipaddress import ip_address
from typing import Literal
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator
from sqlalchemy import select, delete, insert, func
from .db import (
    ROOT,
    EDGE,
    engine,
    prepare,
    events,
    rules,
    audit,
    settings,
    familiar,
    filters,
)
from . import demo, alerts, auth, shield, stats, sites as web
from .detection.engine import Engine, HOUR, RULES
from .detection.model import train
from .parsers.logs import parse
from .parsers.tail import Tail
from .schema import Entry, now

Mode = Literal["demo", "live"]
lock = threading.RLock()
pool = ThreadPoolExecutor(1)
AUTO = "Bộ luật"
DAY = 86400
# A backlog older than this is history, not an attack in progress.
FRESH = 300
STRIKE_MEMORY = 7 * DAY
brain = Engine()
known_sites = {"localhost"}
warned = {}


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


def blocked(c):
    ps = active(c, "live")
    trusted = {p["target"] for p in ps if p["kind"] == "trust"}
    return {
        p["target"]: p["until"]
        for p in ps
        if p["kind"] == "ip" and p["target"] not in trusted
    }


def sync(c):
    trusted = {
        p["target"]: p["until"] for p in active(c, "live") if p["kind"] == "trust"
    }
    write_file(EDGE / "policy.json", {"blocked": blocked(c), "trusted": trusted})
    write_file(EDGE / "sites.json", web.snapshot(c, options(c)))


def expire(c):
    for p in rows(c, select(rules).where(rules.c.until <= now())):
        history(c, p["mode"], f"Hết hạn · {p['target']} · {p['reason']}", "Hệ thống")
        c.execute(delete(rules).where(rules.c.id == p["id"]))


def options(c):
    saved = {
        k: json.loads(v)
        for k, v in c.execute(select(settings)).all()
        if not k.startswith("_")
    }
    return {
        "threshold": 5,
        "limit": 60,
        "automatic": False,
        "ceiling": 600,
        "disabled": [],
        **saved,
        "modules": {**shield.MODULES, **saved.get("modules", {})},
        "limits": {**shield.LIMITS, **saved.get("limits", {})},
    }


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
    ceiling: int = Field(600, ge=60, le=100000)
    disabled: list[Literal[RULES]] = Field([], max_length=len(RULES))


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


def punish(c, kind, target, reason):
    """Apply a temporary automatic policy. Repeat offenders wait twice as long."""
    key = f"_strike:{kind}:{target}"
    saved = c.scalar(select(settings.c.value).where(settings.c.key == key))
    count, last = json.loads(saved) if saved else (0, 0)
    if now() - last > STRIKE_MEMORY:
        count = 0
    store(c, key, [count + 1, now()])
    minutes = min(1440, 15 * 2 ** min(count, 7))
    put(
        c,
        "live",
        Policy(kind=kind, target=target, reason=reason, minutes=minutes),
        AUTO,
    )
    notify((kind, target), f"{reason} · {target} · chặn {minutes} phút")


def notify(key, message):
    """Send at most one message per subject every 15 minutes."""
    if now() - warned.get(key, 0) < 900 or not any(alerts.channels().values()):
        return
    if len(warned) > 5000:
        warned.clear()
    warned[key] = now()
    pool.submit(alerts.notify, "AccessGuard · " + message)


def store(c, key, value):
    c.execute(delete(settings).where(settings.c.key == key))
    c.execute(insert(settings).values(key=key, value=json.dumps(value)))


def record(c, batch):
    if not batch:
        return
    cfg = options(c)
    brain.threshold, brain.limit = cfg["threshold"], cfg["limit"]
    brain.off = set(cfg["disabled"])
    names = {}
    if any(e.rule for e in batch):
        names = dict(c.execute(select(filters.c.id, filters.c.name)).all())
    ps = active(c, "live")
    trusted = {p["target"] for p in ps if p["kind"] == "trust"}
    held = {(p["kind"], p["target"]) for p in ps}
    batch = sorted(batch, key=lambda e: e.ts)
    entries = []
    modes = cfg["modules"]
    view = [
        e.model_copy(update={"signal": ""}) if shield.muted(e, modes) else e
        for e in batch
    ]
    for e, v in zip(batch, brain.process(view)):
        if abs(now() - e.ts) <= FRESH:
            for kind, target, reason in v.bans:
                if (kind, target) in held:
                    continue
                if kind == "ip" and (
                    target in trusted or ip_address(target).is_loopback
                ):
                    continue
                if cfg["automatic"]:
                    punish(c, kind, target, reason)
                    held.add((kind, target))
                else:
                    notify((kind, target), f"{reason} · {target} · chưa chặn")
            if v.soft and v.risk >= 65 and not v.bans:
                notify(("login", str(e.ip)), f"{v.reason} · {v.user} · {e.ip}")
            limit = cfg["limits"].get(e.limit)
            if (
                limit
                and e.source == "proxy"
                and limit["action"] == "block"
                and str(e.ip) not in trusted
                and ("ip", str(e.ip)) not in held
            ):
                why = shield.LIMIT_NAMES[e.limit]
                why += f": {limit['count']} lần trong {limit['seconds']} giây"
                body = Policy(
                    kind="ip", target=str(e.ip), reason=why, minutes=limit["minutes"]
                )
                put(c, "live", body, shield.ACTOR)
                held.add(("ip", str(e.ip)))
                notify(("ip", str(e.ip)), f"{why} · {e.ip}")
        known_sites.add(e.site)
        note = shield.reason(e)
        if note:
            v.raise_to(40 if e.decision == "allow" else 70, note)
        entries.append(
            dict(
                **e.model_dump(exclude={"ip", "decision", "rule", "limit"}),
                ip=str(e.ip),
                action=e.decision,
                risk=min(100, v.risk),
                ml=v.ml,
                reason=f"Luật tùy chỉnh · {names[e.rule]}"
                if e.rule in names
                else note or v.reason,
            )
        )
    c.execute(insert(events), entries)
    for user, ip in brain.dirty:
        first, last, count, country = brain.familiar[user][ip]
        c.execute(delete(familiar).where(familiar.c.user == user, familiar.c.ip == ip))
        c.execute(
            insert(familiar).values(
                user=user, ip=ip, first=first, last=last, count=count, country=country
            )
        )
    brain.dirty.clear()


def recall():
    """Rebuild the in-memory windows after a restart or a failed transaction."""
    global brain
    fresh = Engine()
    with engine.connect() as c:
        modes = options(c)["modules"]
        for r in c.execute(select(familiar)):
            fresh.remember(r.user, r.ip, r.first, r.last, r.count, r.country)
        past = c.execute(
            select(events)
            .where(events.c.ts > now() - HOUR)
            .order_by(events.c.ts.desc(), events.c.id.desc())
            .limit(50000)
        ).all()
        known_sites.update(c.scalars(select(events.c.site).distinct().limit(100)))
    # Familiar addresses already include these sign-ins.
    counts = {u: {i: list(v) for i, v in a.items()} for u, a in fresh.familiar.items()}
    for r in reversed(past):
        e = Entry.model_construct(
            source=r.source, ip=ip_address(r.ip), site=r.site, method=r.method,
            path=r.path, user=r.user, country=r.country or "", status=r.status,
            decision=r.action, ts=r.ts, signal=r.signal or "",
        )  # fmt: skip
        if shield.muted(e, modes):
            e.signal = ""
        fresh.observe(e, r.ip)
    fresh.familiar = counts
    fresh.dirty.clear()
    brain = fresh


@contextlib.contextmanager
def writing():
    """One writer at a time. Memory follows the database when a write is rolled back."""
    with lock:
        try:
            with engine.begin() as c:
                yield c
        except HTTPException:
            raise
        except Exception:
            recall()
            raise


def upkeep():
    with writing() as c:
        expire(c)
        saved = c.scalar(select(settings.c.value).where(settings.c.key == "_cursor"))
        tail = Tail(EDGE / "traffic.jsonl", *json.loads(saved or "[0, 0]"))
        # Catch up quickly after a burst, but give other writers a turn.
        for _ in range(5):
            lines = tail.read(1000)
            batch = []
            for line in lines:
                try:
                    batch.append(Entry(**parse(line, "proxy")))
                except (ValueError, TypeError):
                    logging.warning("Dòng proxy không hợp lệ")
            record(c, batch)
            if len(lines) < 1000:
                break
        cursor = json.dumps([tail.inode, tail.pos])
        if cursor != saved:
            store(c, "_cursor", [tail.inode, tail.pos])
        sync(c)


def clean():
    """Hourly retention. Strikes are forgotten after a week without a new block."""
    days = max(1, int(os.getenv("KEM_RETENTION_DAYS", "30")))
    with writing() as c:
        c.execute(delete(events).where(events.c.ts < now() - days * DAY))
        c.execute(delete(familiar).where(familiar.c.last < now() - 90 * DAY))
        for key, value in c.execute(
            select(settings).where(
                settings.c.key.startswith("_strike", autoescape=True)
            )
        ).all():
            saved = json.loads(value)
            if not isinstance(saved, list) or now() - saved[1] > STRIKE_MEMORY:
                c.execute(delete(settings).where(settings.c.key == key))
    with lock:
        brain.familiar = {
            u: kept
            for u, seen in brain.familiar.items()
            if (kept := {i: v for i, v in seen.items() if v[1] >= now() - 90 * DAY})
        }


origin_online = False


def probe():
    global origin_online
    try:
        with urllib.request.urlopen("http://127.0.0.1:18082/health", timeout=2) as res:
            origin_online = res.status == 200
    except OSError:
        origin_online = False


async def monitor():
    while True:
        await asyncio.to_thread(probe)
        await asyncio.sleep(12)


async def ticker():
    cleaned = 0
    while True:
        try:
            await asyncio.to_thread(upkeep)
            if now() - cleaned >= HOUR:
                cleaned = now()
                await asyncio.to_thread(clean)
        except Exception:
            logging.exception("Đọc log thất bại")
        await asyncio.sleep(1)


@contextlib.asynccontextmanager
async def lifespan(app):
    prepare()
    train()
    recall()
    tasks = [asyncio.create_task(ticker()), asyncio.create_task(monitor())]
    yield
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(
    title="AccessGuard",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=[
        "localhost",
        "127.0.0.1",
        "testserver",
        *os.getenv("KEM_ALLOWED_HOSTS", "").split(),
    ],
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
            # Monitoring staff may lift a block, but not add one or change rules.
            and not (request.method == "DELETE" and path.startswith("/api/policies/"))
        ):
            return JSONResponse({"detail": "Cần quyền quản trị"}, 403)
        request.state.user, request.state.role = who["user"], who["role"]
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


web.connect(writing, history, sync)
shield.connect(
    writing=writing, history=history, store=store, options=options, publish=sync
)
for part in (web, shield, stats):
    app.include_router(part.router)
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
    with writing() as c:
        record(c, batch)
        sync(c)
    return {"received": len(batch)}


@app.get("/api/agent/decision")
def decision(ip: IPvAnyAddress, user: str = "", x_agent_key: str = Header("")):
    check_agent(x_agent_key)
    address = str(getattr(ip, "ipv4_mapped", None) or ip)
    with engine.connect() as c:
        ps = {(p["kind"], p["target"]): p for p in active(c, "live")}
    if ("trust", address) in ps:
        return {"allow": True}
    if ("ip", address) in ps:
        return {"allow": False}
    held = ps.get(("account", user))
    # An automatic lock must not become a way to keep the owner out, so addresses the
    # owner already uses still work. A lock set by an operator applies everywhere.
    if held and held["actor"] == AUTO and brain.known(user, address, now()):
        held = None
    return {"allow": held is None}


@app.get("/api/agent/blocklist")
def blocklist(x_agent_key: str = Header("")):
    """Addresses for host firewalls, with the end time of each block."""
    check_agent(x_agent_key)
    with engine.connect() as c:
        return {"blocked": blocked(c), "now": now()}


@app.post("/api/policies/{mode}")
def add(mode: Mode, p: Policy, request: Request):
    with writing() as c:
        put(c, mode, p, request.state.user)
        if mode == "live":
            sync(c)
    return {"ok": True}


@app.delete("/api/policies/{mode}/{pid}")
def remove(mode: Mode, pid: int, request: Request):
    with writing() as c:
        r = c.execute(
            select(rules).where(rules.c.mode == mode, rules.c.id == pid)
        ).first()
        if not r:
            raise HTTPException(404, "Không tìm thấy chính sách")
        if r.kind == "trust" and request.state.role != "admin":
            raise HTTPException(403, "Cần quyền quản trị")
        c.execute(delete(rules).where(rules.c.id == pid))
        if mode == "live":
            brain.pardon(r.kind, r.target)
        history(c, mode, f"Gỡ chính sách · {r.target} · {r.reason}", request.state.user)
        if mode == "live":
            sync(c)
    return {"ok": True}


@app.put("/api/config")
def save(config: Config, request: Request):
    with writing() as c:
        for k, v in config.model_dump().items():
            store(c, k, v)
        history(
            c,
            "live",
            f"Cập nhật bộ luật · {config.threshold} lỗi / 10 phút · {config.limit} lượt/phút"
            f" · trần {config.ceiling}/phút · tự động {'bật' if config.automatic else 'tắt'}"
            f" · tắt {len(config.disabled)} luật",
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
    slot = (sub.c.ts - start) // width
    group = [slot, sub.c.action, sub.c.country, sub.c.site]
    for i, action, cc, name, n in c.execute(
        select(*group, func.count()).group_by(*group)
    ):
        series[int(i)][{"allow": 1, "block": 2, "challenge": 3}[action]] += n
        sites[name] += n
        if cc and action == "block":
            countries[cc] += n
    return series, last, countries, sites


@app.get("/api/overview")
def overview(mode: Mode = "demo", minutes: int = 15, site: str = ""):
    if minutes not in stats.RANGES:
        raise HTTPException(422, "Khoảng thời gian không hợp lệ")
    t = now()
    with engine.connect() as c:
        ps = active(c, mode)
        if mode == "demo":
            series, items, countries, sites = demo.overview(t, minutes * 60, site, ps)
            extra = demo.figures(t, series, items, countries, site)
            domains = demo.SITES
        else:
            series, items, countries, sites = live(c, t, minutes * 60, site)
            extra = stats.figures(c, t, minutes * 60, site)
            domains = sorted({*known_sites, *(s["name"] for s in web.listed(c))})[:100]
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
            located=(EDGE / "geo.tsv").exists(),
            **extra,
        )


if (ROOT / "dashboard/dist").exists():
    app.mount("/", StaticFiles(directory=ROOT / "dashboard/dist", html=True), name="ui")
