"""Protected websites and operator rules. Both reach the gateway through sites.json."""

import json, os, re
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Literal
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import delete, func, insert, select, update
from .db import engine, filters, sites
from .schema import now
from .stats import today

router = APIRouter()
STATUS = Path(os.getenv("KEM_SITE_STATUS", "/run/accessguard/sites.json"))
LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
METHOD = re.compile(r"[A-Z]{3,10}")
# Go's regexp has no look-around or back references, so the gateway would skip the rule.
UNSUPPORTED = re.compile(r"\(\?(?!:)|\\[1-9]|[*+?}]\+")
ACTIONS = {
    "block": "Chặn",
    "allow": "Cho qua",
    "challenge": "Xác minh trình duyệt",
    "captcha": "Hỏi captcha",
}
writing = history = publish = None


def connect(writer, log, sync):
    """main.py owns the write lock and the audit log."""
    global writing, history, publish
    writing, history, publish = writer, log, sync


def endpoint(value):
    """Return (address, port) for 192.0.2.1:80 or [2001:db8::1]:80."""
    host, _, port = value.strip().rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    elif ":" in host:
        raise ValueError("Viết IPv6 trong ngoặc vuông, ví dụ [2001:db8::1]:80")
    try:
        address = ip_address(host)
    except ValueError:
        raise ValueError("Backend phải có dạng IP:port, ví dụ 203.0.113.10:80")
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("Cổng backend phải từ 1 đến 65535")
    return getattr(address, "ipv4_mapped", None) or address, int(port)


class Site(BaseModel):
    name: str = Field(min_length=4, max_length=253)
    scheme: Literal["http", "https"] = "http"
    backend: str = Field(min_length=4, max_length=60)
    protect: bool = True
    challenge: bool = False
    flood: bool = True

    @field_validator("name")
    @classmethod
    def domain(cls, value):
        value = value.strip().rstrip(".").lower()
        try:
            value = value.encode("idna").decode()
        except UnicodeError:
            raise ValueError("Tên miền không hợp lệ")
        parts = value.split(".")
        if (
            len(parts) < 2
            or parts[-1].isdigit()
            or not all(LABEL.fullmatch(p) for p in parts)
        ):
            raise ValueError("Nhập tên miền không kèm http:// hay đường dẫn")
        return value

    @field_validator("backend")
    @classmethod
    def target(cls, value):
        address, port = endpoint(value)
        text = f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
        if text in os.getenv("KEM_LOCAL_BACKENDS", "").split():
            return text
        # Otherwise a dashboard account could publish services that listen only on
        # this machine, such as its database.
        if (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        ):
            raise ValueError("Không dùng địa chỉ nội bộ của máy chủ firewall")
        if str(address) in os.getenv("KEM_ALLOWED_HOSTS", "").split():
            raise ValueError("Backend trỏ về chính firewall sẽ lặp vòng")
        return text


class Condition(BaseModel):
    field: Literal["ip", "country", "path", "query", "agent", "referer", "method"]
    op: Literal["is", "not", "has", "starts", "regex"]
    value: str = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def check(self):
        self.value = self.value.strip()
        if not self.value or "\x00" in self.value:
            raise ValueError("Giá trị trống")
        if self.field in ("ip", "method", "country") and self.op not in ("is", "not"):
            raise ValueError("IP, quốc gia và phương thức chỉ dùng bằng hoặc khác")
        if self.field == "ip":
            try:
                found = [
                    str(ip_network(v.strip(), strict=False))
                    for v in self.value.split(",")
                ]
            except ValueError:
                raise ValueError("IP không hợp lệ. Ví dụ 203.0.113.5, 198.51.100.0/24")
            self.value = ", ".join(found)
        elif self.field == "country":
            found = [v.strip().upper() for v in self.value.split(",")]
            if not all(re.fullmatch("[A-Z]{2}", v) for v in found):
                raise ValueError("Dùng mã quốc gia 2 chữ. Ví dụ VN, US")
            self.value = ", ".join(found)
        elif self.field == "method":
            found = [v.strip().upper() for v in self.value.split(",")]
            if not all(METHOD.fullmatch(v) for v in found):
                raise ValueError("Phương thức không hợp lệ. Ví dụ GET, POST")
            self.value = ", ".join(found)
        elif self.op == "regex":
            if UNSUPPORTED.search(self.value):
                raise ValueError("Biểu thức dùng cú pháp mà gateway không hỗ trợ")
            try:
                re.compile(self.value)
            except re.error:
                raise ValueError("Biểu thức chính quy không hợp lệ")
        elif self.field == "path" and self.op in ("is", "starts"):
            if not self.value.startswith("/"):
                raise ValueError("Đường dẫn phải bắt đầu bằng /")
        return self


class Filter(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    site: str = Field("", max_length=253)
    action: Literal["block", "allow", "challenge", "captcha"]
    when: list[Condition] = Field(min_length=1, max_length=5)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def strip(cls, value):
        if len(value.strip()) < 2:
            raise ValueError("Tên luật quá ngắn")
        return value.strip()


def listed(c):
    return [dict(r) for r in c.execute(select(sites).order_by(sites.c.name)).mappings()]


def ordered(c):
    found = c.execute(select(filters).order_by(filters.c.position, filters.c.id))
    return [{**r, "when": json.loads(r["when"])} for r in found.mappings()]


def snapshot(c, config):
    keep = ("name", "scheme", "backend", "protect", "challenge", "flood")
    return {
        "sites": [{k: s[k] for k in keep} for s in listed(c)],
        "rules": [
            {k: r[k] for k in ("id", "site", "action", "when")}
            for r in ordered(c)
            if r["enabled"]
        ],
        **{k: config[k] for k in ("ceiling", "modules", "limits")},
    }


def status():
    """Written by the root helper that manages nginx and certificates."""
    try:
        return json.loads(STATUS.read_text())
    except (OSError, ValueError):
        return {}


def overview(c):
    report = status()
    found = report.get("sites", {})
    counts, hits = today(c)
    return {
        "address": report.get("address", ""),
        "sites": [
            {
                **s,
                "state": found.get(s["name"], {"code": "waiting"}),
                "today": counts.get(s["name"], [0, 0]),
            }
            for s in listed(c)
        ],
        "rules": [{**r, "hits": hits.get(r["name"], 0)} for r in ordered(c)],
    }


def number(c, table):
    return c.scalar(select(func.count()).select_from(table))


@router.get("/api/sites")
def read():
    with engine.connect() as c:
        return overview(c)


@router.post("/api/sites")
def create(s: Site, request: Request):
    with writing() as c:
        if c.scalar(select(sites.c.name).where(sites.c.name == s.name)):
            raise HTTPException(409, "Tên miền này đã có")
        if number(c, sites) >= 50:
            raise HTTPException(422, "Tối đa 50 website")
        c.execute(insert(sites).values(**s.model_dump(), created=now()))
        history(c, "live", f"Thêm website {s.name} · {s.scheme}://{s.backend}", request.state.user)
        publish(c)
    return {"ok": True}


@router.put("/api/sites/{name}")
def edit(name: str, s: Site, request: Request):
    if s.name != name:
        raise HTTPException(422, "Không đổi được tên miền. Hãy thêm website mới")
    with writing() as c:
        done = c.execute(update(sites).where(sites.c.name == name).values(**s.model_dump()))
        if not done.rowcount:
            raise HTTPException(404, "Không tìm thấy website")
        history(
            c, "live",
            f"Sửa website {name} · {s.scheme}://{s.backend}"
            f" · chặn mẫu tấn công {'bật' if s.protect else 'tắt'}"
            f" · giới hạn tần suất {'bật' if s.flood else 'tắt'}"
            f" · xác minh trình duyệt {'bật' if s.challenge else 'tắt'}",
            request.state.user,
        )  # fmt: skip
        publish(c)
    return {"ok": True}


@router.delete("/api/sites/{name}")
def drop(name: str, request: Request):
    with writing() as c:
        if not c.execute(delete(sites).where(sites.c.name == name)).rowcount:
            raise HTTPException(404, "Không tìm thấy website")
        gone = c.execute(delete(filters).where(filters.c.site == name)).rowcount
        history(c, "live", f"Xóa website {name} và {gone} luật riêng", request.state.user)
        publish(c)
    return {"ok": True}


def fields(c, f):
    if f.site and f.site != "localhost":
        if not c.scalar(select(sites.c.name).where(sites.c.name == f.site)):
            raise HTTPException(422, "Website của luật không tồn tại")
    value = f.model_dump()
    value["when"] = json.dumps(value["when"], ensure_ascii=False)
    return value


@router.post("/api/rules")
def append(f: Filter, request: Request):
    with writing() as c:
        if number(c, filters) >= 100:
            raise HTTPException(422, "Tối đa 100 luật")
        last = c.scalar(select(func.max(filters.c.position))) or 0
        c.execute(insert(filters).values(**fields(c, f), position=last + 1, created=now()))
        history(c, "live", f"Thêm luật {f.name} · {ACTIONS[f.action]}", request.state.user)
        publish(c)
    return {"ok": True}


@router.put("/api/rules/{rid}")
def replace(rid: int, f: Filter, request: Request):
    with writing() as c:
        done = c.execute(update(filters).where(filters.c.id == rid).values(**fields(c, f)))
        if not done.rowcount:
            raise HTTPException(404, "Không tìm thấy luật")
        state = "bật" if f.enabled else "tắt"
        history(c, "live", f"Sửa luật {f.name} · {ACTIONS[f.action]} · {state}", request.state.user)
        publish(c)
    return {"ok": True}


@router.post("/api/rules/{rid}/up")
def raise_priority(rid: int, request: Request):
    with writing() as c:
        found = ordered(c)
        i = next((i for i, r in enumerate(found) if r["id"] == rid), None)
        if i is None:
            raise HTTPException(404, "Không tìm thấy luật")
        if i:
            found[i - 1], found[i] = found[i], found[i - 1]
            for place, r in enumerate(found, 1):
                c.execute(update(filters).where(filters.c.id == r["id"]).values(position=place))
            history(c, "live", f"Ưu tiên luật {found[i - 1]['name']} lên vị trí {i}", request.state.user)
            publish(c)
    return {"ok": True}


@router.delete("/api/rules/{rid}")
def discard(rid: int, request: Request):
    with writing() as c:
        name = c.scalar(select(filters.c.name).where(filters.c.id == rid))
        if name is None:
            raise HTTPException(404, "Không tìm thấy luật")
        c.execute(delete(filters).where(filters.c.id == rid))
        history(c, "live", f"Xóa luật {name}", request.state.user)
        publish(c)
    return {"ok": True}
