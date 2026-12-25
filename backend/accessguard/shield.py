"""Attack modules and rate limits. The gateway enforces both and reads them from sites.json."""

from typing import Literal
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, field_validator
from .detection.signatures import CATALOG

router = APIRouter()
NAMES = {k: v["name"] for k, v in CATALOG.items()}
MODES = {
    "off": "Tắt",
    "audit": "Chỉ ghi nhận",
    "balance": "Cân bằng",
    "strict": "Nghiêm ngặt",
}
MODULES = {k: "balance" for k in CATALOG}
LIMITS = {
    "access": dict(on=True, count=300, seconds=60, minutes=30, action="challenge"),
    "attack": dict(on=True, count=10, seconds=60, minutes=30, action="block"),
    "error": dict(on=True, count=20, seconds=10, minutes=30, action="block"),
}
LIMIT_NAMES = {
    "access": "Vượt giới hạn truy cập",
    "attack": "Tấn công nhiều lần",
    "error": "Gây lỗi 403, 404 liên tục",
}
ACTOR = "Giới hạn tần suất"
writing = history = store = options = publish = None


def connect(**tools):
    """main.py owns the write lock, the audit log and the settings table."""
    globals().update(tools)


class Modules(BaseModel):
    modes: dict[str, Literal["off", "audit", "balance", "strict"]]

    @field_validator("modes")
    @classmethod
    def names(cls, value):
        if not value or set(value) - set(CATALOG):
            raise ValueError("Loại tấn công không tồn tại")
        return value


class Limit(BaseModel):
    on: bool
    count: int = Field(ge=3, le=100000)
    seconds: int = Field(ge=5, le=3600)
    minutes: int = Field(ge=1, le=1440)
    action: Literal["block", "challenge"] = "block"


class Limits(BaseModel):
    access: Limit
    attack: Limit
    error: Limit

    @field_validator("attack", "error")
    @classmethod
    def block_only(cls, value):
        if value.action != "block":
            raise ValueError("Chỉ giới hạn truy cập dùng được xác minh trình duyệt")
        return value


def muted(e, modes):
    """A module that only records must not lead to an automatic block."""
    return e.source == "proxy" and modes.get(e.signal, "balance") in ("off", "audit")


def reason(e):
    if e.limit:
        return LIMIT_NAMES[e.limit]
    if e.source != "proxy" or e.signal not in NAMES:
        return ""
    return ("Chặn " if e.decision == "block" else "Ghi nhận ") + NAMES[e.signal]


@router.get("/api/modules")
def catalog():
    return [{"key": k, "name": v["name"], "hint": v["hint"]} for k, v in CATALOG.items()]


@router.put("/api/modules")
def save_modules(m: Modules, request: Request):
    with writing() as c:
        old = options(c)["modules"]
        changed = [k for k in CATALOG if m.modes.get(k, old[k]) != old[k]]
        store(c, "modules", {**old, **m.modes})
        for k in changed:
            history(c, "live", f"{NAMES[k]} · {MODES[m.modes[k]]}", request.state.user)
        publish(c)
    return {"ok": True}


@router.put("/api/limits")
def save_limits(limits: Limits, request: Request):
    with writing() as c:
        value = limits.model_dump()
        store(c, "limits", value)
        text = ", ".join(
            f"{LIMIT_NAMES[k].lower()} {v['count']} lần/{v['seconds']} giây"
            if v["on"]
            else f"{LIMIT_NAMES[k].lower()} tắt"
            for k, v in value.items()
        )
        history(c, "live", f"Giới hạn tần suất · {text}", request.state.user)
        publish(c)
    return {"ok": True}
