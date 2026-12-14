"""Operator authentication for the private staging dashboard."""

import hashlib, hmac, json, os, secrets, threading, time
from collections import deque
from fastapi import Request, HTTPException, Response
from pydantic import BaseModel, Field
from .db import RUNTIME

profiles = RUNTIME / "operators.json"
mutex = threading.Lock()
sessions = {}
attempts = deque()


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


def login(body: Login, response: Response):
    if not profiles.exists():
        raise HTTPException(503, "Chưa tạo tài khoản")
    with mutex:
        now = time.time()
        while attempts and attempts[0] < now - 60:
            attempts.popleft()
        if len(attempts) >= 10:
            raise HTTPException(429, "Thử lại sau một phút")
        attempts.append(now)
        users = json.loads(profiles.read_text())
        profile = users.get(body.user, users["admin"])
        valid = hmac.compare_digest(
            profile["hash"], digest(body.password, profile["salt"])
        )
        if not valid or body.user not in users:
            raise HTTPException(401, "Thông tin đăng nhập không đúng")
        attempts.pop()
        key = secrets.token_urlsafe(32)
        info = {"user": body.user, "role": profile["role"], "stage": True}
        for old in list(sessions):
            if sessions[old][0] <= now:
                del sessions[old]
        sessions[key] = (now + 8 * 3600, info)
    response.set_cookie(
        "kem_sid",
        key,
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
