import os, json, time, tempfile, sys
from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy import delete, update
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sandbox = tempfile.TemporaryDirectory()
os.environ.update(
    KEM_RUNTIME=sandbox.name, KEM_AGENT_TOKEN="test-run-only", KEM_LOCAL_DEMO="1"
)
os.environ.pop("DATABASE_URL", None)
from accessguard import main as m
from accessguard.parsers.logs import parse
from accessguard import auth
from accessguard.db import EDGE, meta, engine, rules
from accessguard import demo

ui = {"x-kem": "dashboard"}
agent = {"x-agent-key": "test-run-only"}


@pytest.fixture
def client():
    meta.create_all(engine)
    with engine.begin() as c:
        for table in meta.sorted_tables:
            c.execute(delete(table))
    with TestClient(m.app) as api:
        yield api


def test_demo(client):
    before = client.get("/api/overview").json()
    assert len(before["series"]) == 60
    assert sum(before["sites"].values()) == sum(sum(p[1:]) for p in before["series"])
    assert sum(before["countries"].values()) == sum(p[2] for p in before["series"])
    assert not client.get("/api/overview?mode=live").json()["items"]
    assert client.get("/api/overview?minutes=55").status_code == 422


def test_ttl(client):
    r = client.post(
        "/api/policies/live",
        headers=ui,
        json=dict(kind="ip", target="192.0.2.1", minutes=1, reason="Kiểm tra"),
    )
    assert r.is_success
    with engine.begin() as c:
        c.execute(update(rules).values(until=int(time.time()) - 1))
    m.upkeep()
    assert not json.loads((EDGE / "policy.json").read_text())["blocked"]
    assert any(
        "Hết hạn" in a["detail"]
        for a in client.get("/api/overview?mode=live").json()["audit"]
    )


def test_trusted(client):
    for kind, target in [("account", "employee"), ("trust", "192.0.2.7")]:
        assert client.post(
            "/api/policies/live",
            headers=ui,
            json=dict(kind=kind, target=target, reason="Thử nghiệm"),
        ).is_success
    for ip, expected in [("192.0.2.7", True), ("192.0.2.8", False)]:
        assert (
            client.get(
                "/api/agent/decision",
                params=dict(ip=ip, user="employee"),
                headers=agent,
            ).json()["allow"]
            == expected
        )
    assert (
        client.post(
            "/api/policies/live",
            headers=ui,
            json=dict(kind="ip", target="192.0.2.7", reason="Từ chối"),
        ).status_code
        == 409
    )


def test_isolation(client):
    assert client.post(
        "/api/policies/demo",
        headers=ui,
        json=dict(kind="ip", target="192.0.2.9", reason="Lab"),
    ).is_success
    assert not client.get("/api/overview?mode=live").json()["policies"]
    assert not client.get("/api/overview?mode=live").json()["audit"]
    assert client.delete("/api/policies/live/1", headers=ui).status_code == 404


def test_auth(client):
    try:
        auth.profiles.write_text(
            json.dumps(
                {
                    "admin": auth.account("local-only", "admin"),
                    "viewer": auth.account("monitor", "viewer"),
                }
            )
        )
        assert client.get("/api/overview").status_code == 401
        assert (
            client.post(
                "/api/login", headers=ui, json={"user": "viewer", "password": "monitor"}
            ).status_code
            == 200
        )
        assert client.get("/api/overview").status_code == 200
        assert (
            client.put(
                "/api/config",
                headers=ui,
                json={"automatic": True, "limit": 15, "threshold": 3},
            ).status_code
            == 403
        )
        assert client.post("/api/logout", headers=ui).status_code == 200
        assert client.get("/api/overview").status_code == 401
    finally:
        auth.profiles.unlink(missing_ok=True)


def test_agent(client):
    assert client.post("/api/agent/events", json=[]).status_code == 403
    assert client.put(
        "/api/config", headers=ui, json={"automatic": True, "limit": 60, "threshold": 5}
    ).is_success
    sample = {
        "ip": "192.0.2.22",
        "source": "app",
        "path": "/login?private=1",
        "status": 401,
        "user": "sample",
        "decision": "block",
    }
    assert (
        client.post("/api/agent/events", headers=agent, json=[sample] * 5).json()[
            "received"
        ]
        == 5
    )
    d = client.get("/api/overview?mode=live").json()
    assert d["policies"][0]["target"] == sample["ip"]
    assert d["items"][0]["path"] == "/login"
    assert d["items"][0]["risk"] >= 75


def test_cursor(client):
    f = EDGE / "traffic.jsonl"
    line = json.dumps(dict(ip="127.0.0.1", source="proxy", path="/intranet"))
    try:
        f.write_text(line + "\n" + line[:10])
        m.upkeep()
        m.upkeep()
        assert len(client.get("/api/overview?mode=live").json()["items"]) == 1
        with f.open("a") as out:
            out.write(line[10:] + "\n")
        m.upkeep()
        assert len(client.get("/api/overview?mode=live").json()["items"]) == 2
    finally:
        f.unlink(missing_ok=True)


def test_parsers():
    assert (
        parse(
            '192.0.2.12 - - [14/Dec/2026:01:55:36 +0700] "GET /home?private=1 HTTP/1.1" 200 123',
            "nginx",
        )["path"]
        == "/home"
    )
    assert (
        parse(
            "sshd[7]: Accepted publickey for sample from 192.0.2.22 port 5000", "ssh"
        )["status"]
        == 200
    )
    assert (
        parse(
            "sshd-session[88]: Failed password for sample from 192.0.2.22 port 5000",
            "ssh",
        )["status"]
        == 401
    )
    assert parse('{"ip":"192.0.2.1","password":"omitted"}', "app") == {
        "source": "app",
        "ip": "192.0.2.1",
    }
