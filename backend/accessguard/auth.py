"""Operator authentication for the private staging dashboard."""

import hashlib, hmac, json, os, secrets, threading, time
from collections import deque
from fastapi import Request, HTTPException, Response
from pydantic import BaseModel, Field
from .db import RUNTIME

profiles = RUNTIME / "operators.json"
mutex = threading.Lock()
sessions = {}
attempts = {}
LIMIT, TOTAL = 10, 60
# Checked when the account does not exist, so both cases take the same time.
NOBODY = {"salt": secrets.token_hex(16), "hash": secrets.token_hex(64)}


class Login(BaseModel):
    user: str = Field(max_length=50)
    password: str = Field(max_length=160)


def digest(password, salt):
    return hashlib.scrypt(
        password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1
    ).hex()


def account(password, role):
    salt = secrets.token_hex(16)
    return dict(role=role, salt=salt, hash=digest(password, salt))


def identify(request):
    if not profiles.exists() and os.getenv("KEM_LOCAL_DEMO") == "1":
        return {"user": "local", "role": "admin", "stage": False}
    with mutex:
        session = sessions.get(request.cookies.get("kem_sid"))
        if session and session[0] > time.time():
            return session[1]
    return None


def login(body: Login, request: Request, response: Response):
    if not profiles.exists():
        raise HTTPException(503, "Chưa tạo tài khoản")
    now = time.time()
    key = (request.client.host if request.client else "", body.user)
    with mutex:
        for old in list(attempts):
            while attempts[old] and attempts[old][0] < now - 60:
                attempts[old].popleft()
            if not attempts[old]:
                del attempts[old]
        # Failures on one account must not lock out the other operators.
        if (
            len(attempts.get(key, ())) >= LIMIT
            or sum(map(len, attempts.values())) >= TOTAL
        ):
            raise HTTPException(429, "Thử lại sau một phút")
        attempts.setdefault(key, deque()).append(now)
    # scrypt is slow on purpose. Keep it outside the lock every request needs.
    profile = json.loads(profiles.read_text()).get(body.user)
    checked = profile or NOBODY
    valid = hmac.compare_digest(checked["hash"], digest(body.password, checked["salt"]))
    if not valid or not profile:
        raise HTTPException(401, "Thông tin đăng nhập không đúng")
    sid = secrets.token_urlsafe(32)
    info = {"user": body.user, "role": profile["role"], "stage": True}
    with mutex:
        attempts.pop(key, None)
        for old in list(sessions):
            if sessions[old][0] <= now:
                del sessions[old]
        sessions[sid] = (now + 8 * 3600, info)
    response.set_cookie(
        "kem_sid",
        sid,
        httponly=True,
        samesite="strict",
        secure=os.getenv("KEM_SECURE_COOKIE") == "1",
        max_age=8 * 3600,
        path="/api",
    )
    return info


def logout(request: Request, response: Response):
    with mutex:
        sessions.pop(request.cookies.get("kem_sid"), None)
    response.delete_cookie("kem_sid", path="/api")
    return {"ok": True}
