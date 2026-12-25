"""Event format shared by the API and collectors. Imports no database or model code."""

import time
from typing import Literal
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator, model_validator
from .detection.signatures import inspect


def now():
    return int(time.time())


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
    signal: Literal["", "sqli", "xss", "traversal", "probe"] = ""
    rule: int = Field(0, ge=0)  # operator rule that decided, set by the gateway

    @model_validator(mode="before")
    @classmethod
    def clean(cls, data):
        """Classify the request target first, then drop the query string."""
        if not isinstance(data, dict):
            return data
        data = dict(data)
        path = data.get("path")
        if isinstance(path, str):
            if not data.get("signal"):
                data["signal"] = inspect(path)
            data["path"] = path.split("?", 1)[0].split("#", 1)[0][:180]
        for key in ("path", "user", "method"):
            # PostgreSQL text columns reject NUL, one such name would fail a batch.
            if isinstance(data.get(key), str):
                data[key] = data[key].replace("\x00", "").strip()
        return data

    @field_validator("ip")
    @classmethod
    def unmap(cls, ip):
        """::ffff:192.0.2.1 and 192.0.2.1 are the same client."""
        return getattr(ip, "ipv4_mapped", None) or ip
