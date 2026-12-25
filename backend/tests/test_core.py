import os, json, time, tempfile, sys
from datetime import datetime, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy import delete, update
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sandbox = tempfile.TemporaryDirectory()
os.environ.update(
    KEM_RUNTIME=sandbox.name, KEM_AGENT_TOKEN="test-run-only", KEM_LOCAL_DEMO="1"
)
# Set KEM_TEST_DATABASE to an empty PostgreSQL database to run the same tests there.
os.environ.pop("DATABASE_URL", None)
if os.getenv("KEM_TEST_DATABASE"):
    os.environ["DATABASE_URL"] = os.environ["KEM_TEST_DATABASE"]
from accessguard import main as m
from accessguard.parsers.logs import expand, parse
from accessguard.parsers.tail import Tail
from accessguard.schema import Entry
from accessguard.detection.engine import Engine
from accessguard.detection.signatures import inspect
from accessguard import auth
from accessguard.db import EDGE, meta, engine, prepare, rules, settings

ui = {"x-kem": "dashboard"}
agent = {"x-agent-key": "test-run-only"}


@pytest.fixture
def client():
    prepare()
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
        Entry(
            **parse(
                '192.0.2.12 - - [14/Dec/2026:01:55:36 +0700] "GET /home?private=1 HTTP/1.1" 200 123',
                "nginx",
            )
        ).path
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


def config(client, **values):
    body = {"automatic": True, "limit": 60, "threshold": 5, **values}
    assert client.put("/api/config", headers=ui, json=body).is_success


def send(client, *batch):
    r = client.post("/api/agent/events", headers=agent, json=list(batch))
    assert r.is_success, r.text


def login(ip, user="sample", ok=False, **extra):
    return dict(
        source="app",
        ip=ip,
        path="/login",
        user=user,
        status=200 if ok else 401,
        **extra,
    )


def policies(client):
    found = client.get("/api/overview?mode=live").json()["policies"]
    return {(p["kind"], p["target"]): p for p in found}


def allowed(client, ip, user=""):
    return client.get(
        "/api/agent/decision", params=dict(ip=ip, user=user), headers=agent
    ).json()["allow"]


def test_single_mistake_is_not_high_risk():
    """The clock is fixed, because the model treats nights as unusual."""
    monday = 1765155600  # 2025-12-08 08:00 in Vietnam
    for ts, risk, reason in (
        (monday, 28, "Xác thực thất bại"),
        (monday + 15 * 3600, 50, "Hành vi bất thường"),
    ):
        entry = Entry(**login("192.0.2.30", decision="block"), ts=ts)
        found = Engine().process([entry])[0]
        assert (found.risk, found.reason, found.bans) == (risk, reason, [])


def test_owner_survives_a_deliberate_lockout(client):
    config(client)
    home, day = "198.51.100.7", 86400
    send(client, login(home, "owner", True, ts=int(time.time()) - 2 * day))
    send(client, *[login(f"203.0.113.{i % 3 + 1}", "owner") for i in range(12)])
    found = policies(client)
    assert found["account", "owner"]["actor"] == "Bộ luật"
    assert not allowed(client, "203.0.113.99", "owner")
    assert allowed(client, home, "owner")
    # An operator's lock has no such exception.
    pid = found["account", "owner"]["id"]
    assert client.delete(f"/api/policies/live/{pid}", headers=ui).is_success
    assert client.post(
        "/api/policies/live",
        headers=ui,
        json=dict(kind="account", target="owner", reason="Nghỉ việc"),
    ).is_success
    assert not allowed(client, home, "owner")


def test_familiar_addresses_survive_a_restart(client):
    config(client)
    home = "198.51.100.8"
    send(client, login(home, "owner", True, ts=int(time.time()) - 2 * 86400))
    m.recall()
    assert m.brain.known("owner", home, m.now())
    assert not m.brain.known("owner", "203.0.113.5", m.now())


def test_guessing_the_password_does_not_make_an_address_familiar(client):
    send(client, login("198.51.100.9", "owner", True, ts=int(time.time()) - 2 * 86400))
    send(client, login("203.0.113.5", "owner", True))
    assert not m.brain.known("owner", "203.0.113.5", m.now())
    item = client.get("/api/overview?mode=live").json()["items"][0]
    assert item["reason"] == "Đăng nhập từ IP lạ"


def test_trusted_and_loopback_are_never_blocked(client):
    config(client)
    assert client.post(
        "/api/policies/live",
        headers=ui,
        json=dict(kind="trust", target="192.0.2.40", reason="Quản trị"),
    ).is_success
    for ip in ("192.0.2.40", "127.0.0.1", "::ffff:127.0.0.1"):
        send(client, *[login(ip)] * 20)
    assert not [k for k in policies(client) if k[0] == "ip"]


def test_blocks_double_and_every_change_is_audited(client):
    config(client)
    for minutes in (15, 30, 60):
        send(client, *[login("192.0.2.41")] * 5)
        p = policies(client)["ip", "192.0.2.41"]
        assert p["until"] - p["created"] == minutes * 60
        assert client.delete(f"/api/policies/live/{p['id']}", headers=ui).is_success
        # Lifting a block also resets the counters that caused it.
        send(client, login("192.0.2.41"))
        assert ("ip", "192.0.2.41") not in policies(client)
        m.brain.pardon("ip", "192.0.2.41")
    log = [a["detail"] for a in client.get("/api/overview?mode=live").json()["audit"]]
    assert sum(d.startswith("Chặn IP") for d in log) == 3
    assert sum(d.startswith("Gỡ chính sách") for d in log) == 3


def test_old_events_never_block(client):
    config(client)
    send(client, *[login("192.0.2.42", ts=int(time.time()) - 3600)] * 9)
    assert not policies(client)


def test_attack_signatures(client):
    config(client)
    send(client, *[dict(source="nginx", ip="192.0.2.43", path="/s?q=1%27%20UNION%20SELECT%201--")] * 2)  # fmt: skip
    item = client.get("/api/overview?mode=live").json()["items"][0]
    assert (item["path"], item["signal"]) == ("/s", "sqli")
    assert ("ip", "192.0.2.43") in policies(client)
    for target, tag in {
        "/a?q=%2527%20or%20%25271%2527=%25271": "sqli",
        "/a?q=<img src=x onerror=alert(1)>": "xss",
        "/a?f=..%2f..%2fetc/passwd": "traversal",
        "/.git/config": "probe",
        "/search?q=O%27Brien": "",
        "/search?q=select+phòng+họp": "",
        "/search?q=1+or+2+ngày": "",
        "/search?q=../": "",
        "/search?q=/.env": "",
    }.items():
        assert inspect(target) == tag, target


def test_nginx_and_gateway_copies_count_once(client):
    config(client, limit=10)
    one = dict(ip="192.0.2.44", path="/a")
    send(client, *[dict(one, source=s) for s in ("proxy", "nginx") for _ in range(10)])
    assert not policies(client)
    send(client, dict(one, source="nginx"))
    assert ("ip", "192.0.2.44") in policies(client)


def test_account_names_cannot_forge_an_ssh_source():
    line = "sshd[1]: Failed password for invalid user a from 10.0.0.1 port 1 ssh2 from 203.0.113.66 port 22 ssh2"
    assert parse(line, "ssh")["ip"] == "203.0.113.66"
    folded = "Dec 14 01:00:00 h sshd[1]: message repeated 3 times: [ Failed password for root from 203.0.113.66 port 22 ssh2]"
    assert len(expand(folded, "ssh")) == 3
    modern = "2026-12-14T01:00:00.123+07:00 h sshd[1]: Accepted publickey for a from 192.0.2.1 port 2 ssh2: ED25519 SHA256:x"
    wanted = datetime(2026, 12, 13, 18, tzinfo=timezone.utc).timestamp()
    assert parse(modern, "ssh")["ts"] == wanted
    evil = (
        '203.0.113.5 - [x [14/Dec/2026:01:55:36 +0700] "GET /a HTTP/1.1" 200 1 "-" "-"'
    )
    assert parse(evil, "nginx")["path"] == "/a"


def test_bad_lines_do_not_stall_the_reader(client):
    f = EDGE / "traffic.jsonl"
    try:
        f.write_text('5\n[]\nnull\n{"ip":{}}\nxx\n{"ip":"192.0.2.50","path":"/ok"}\n')
        m.upkeep()
        assert client.get("/api/overview?mode=live").json()["items"][0]["path"] == "/ok"
    finally:
        f.unlink(missing_ok=True)


def test_rotation_keeps_every_line(tmp_path):
    f = tmp_path / "a.log"
    f.write_text("1\n2\n")
    tail = Tail(f)
    assert tail.read(1) == [b"1\n"]
    f.rename(tmp_path / "a.log.1")
    f.write_text("3\n4")
    lines = tail.read(9) + tail.read(9)
    assert lines == [b"2\n", b"3\n"]
    f.write_text("")
    f.write_text("5\n")
    tail.pos = 99
    assert tail.read(9) == [b"5\n"]


def test_failed_write_leaves_memory_consistent(client, monkeypatch):
    config(client)
    send(client, *[login("192.0.2.60")] * 2)
    monkeypatch.setattr(m, "sync", lambda c: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        send(client, *[login("192.0.2.60")] * 2)
    monkeypatch.undo()
    send(client, *[login("192.0.2.60")] * 2)
    assert not policies(client)


def test_monitoring_staff_may_only_lift_blocks(client):
    made = {}
    for kind, target in [("ip", "192.0.2.61"), ("trust", "192.0.2.62")]:
        body = dict(kind=kind, target=target, reason="Thử nghiệm")
        assert client.post("/api/policies/live", headers=ui, json=body).is_success
        made[kind] = policies(client)[kind, target]["id"]
    try:
        auth.profiles.write_text(json.dumps({"viewer": auth.account("v", "viewer")}))
        # No administrator in the file must not break the login page.
        bad = {"user": "nobody", "password": "x"}
        assert client.post("/api/login", headers=ui, json=bad).status_code == 401
        good = {"user": "viewer", "password": "v"}
        assert client.post("/api/login", headers=ui, json=good).is_success
        assert (
            client.post("/api/policies/live", headers=ui, json=body).status_code == 403
        )
        assert client.delete(f"/api/policies/live/{made['trust']}", headers=ui).status_code == 403  # fmt: skip
        assert client.delete(f"/api/policies/live/{made['ip']}", headers=ui).is_success
    finally:
        auth.profiles.unlink(missing_ok=True)


def test_failures_on_one_operator_do_not_lock_the_others(client):
    try:
        auth.attempts.clear()
        auth.profiles.write_text(json.dumps({"admin": auth.account("a", "admin")}))
        wrong = {"user": "guest", "password": "x"}
        codes = [client.post("/api/login", headers=ui, json=wrong).status_code for _ in range(11)]  # fmt: skip
        assert codes == [401] * 10 + [429]
        right = {"user": "admin", "password": "a"}
        assert client.post("/api/login", headers=ui, json=right).is_success
    finally:
        auth.attempts.clear()
        auth.profiles.unlink(missing_ok=True)


def test_retention(client, monkeypatch):
    monkeypatch.setenv("KEM_RETENTION_DAYS", "1")
    old = int(time.time()) - 3 * 86400
    send(client, login("192.0.2.70", ts=old), login("192.0.2.70"))
    with engine.begin() as c:
        m.store(c, "_strike:ip:192.0.2.71", [3, old - 10 * 86400])
        m.store(c, "_strike:ip:192.0.2.72", [3, int(time.time())])
    m.clean()
    with engine.connect() as c:
        assert c.scalar(m.select(m.func.count()).select_from(m.events)) == 1
        keys = set(c.scalars(m.select(settings.c.key)))
    assert "_strike:ip:192.0.2.71" not in keys and "_strike:ip:192.0.2.72" in keys


def test_firewall_plan():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "agent"))
    import enforce

    net = enforce.ipaddress.ip_network("192.0.2.10/32")
    raw = {"192.0.2.1": 100, "2001:db8::1": 100, "192.0.2.10": 100, "127.0.0.1": 100, "x; flush": 9}  # fmt: skip
    want = enforce.usable(raw, [net])
    assert [str(i) for i in want] == ["192.0.2.1", "2001:db8::1"]
    script = enforce.plan({}, want, 40)
    assert "blocked4 { 192.0.2.1 timeout 60s }" in script and "blocked6" in script
    assert enforce.plan(want, want, 40) == ""
    assert enforce.plan(want, {}, 40).count("delete element") == 2


def site(client, name="shop.example.com", **extra):
    body = dict(name=name, backend="203.0.113.10:80", **extra)
    return client.post("/api/sites", headers=ui, json=body)


def test_websites_reach_the_gateway(client):
    assert site(client, " Shop.Example.com. ").is_success
    assert site(client).status_code == 409
    found = client.get("/api/sites").json()["sites"]
    assert [s["name"] for s in found] == ["shop.example.com"]
    assert found[0]["protect"] and not found[0]["challenge"]
    saved = json.loads((EDGE / "sites.json").read_text())
    assert saved["sites"][0]["backend"] == "203.0.113.10:80"
    assert "shop.example.com" in client.get("/api/overview?mode=live").json()["domains"]
    assert client.delete("/api/sites/shop.example.com", headers=ui).is_success
    assert not json.loads((EDGE / "sites.json").read_text())["sites"]
    assert client.delete("/api/sites/shop.example.com", headers=ui).status_code == 404


def test_backends_cannot_expose_the_firewall_host(client, monkeypatch):
    monkeypatch.setenv("KEM_ALLOWED_HOSTS", "198.51.100.1")
    for backend in (
        "127.0.0.1:5432", "[::1]:80", "[::ffff:127.0.0.1]:80", "169.254.169.254:80",
        "0.0.0.0:80", "198.51.100.1:443", "example.com:80", "203.0.113.1", "203.0.113.1:0",
        "203.0.113.1:99999",
    ):  # fmt: skip
        body = dict(name="a.example.com", backend=backend)
        r = client.post("/api/sites", headers=ui, json=body)
        assert r.status_code == 422, backend
    monkeypatch.setenv("KEM_LOCAL_BACKENDS", "127.0.0.1:18082")
    body = dict(name="a.example.com", backend="127.0.0.1:18082")
    assert client.post("/api/sites", headers=ui, json=body).is_success
    for name in ("localhost", "10.0.0.1", "http://a.com", "a.com/x", "-a.com", "a b.com", "a.com;"):
        assert site(client, name).status_code == 422, name


def test_operator_rules(client):
    site(client)

    def add(name, when, action="block", where=""):
        body = dict(name=name, action=action, site=where, when=when)
        return client.post("/api/rules", headers=ui, json=body)

    office = [dict(field="ip", op="not", value="198.51.100.7/24, 203.0.113.5")]
    assert add("Quản trị", [dict(field="path", op="starts", value="/admin"), *office]).is_success
    assert add("Bot", [dict(field="agent", op="regex", value="curl|scrapy")], "captcha", "shop.example.com").is_success
    for bad in (
        dict(field="ip", op="has", value="1"),
        dict(field="ip", op="is", value="abc"),
        dict(field="path", op="regex", value="(?=x)"),
        dict(field="path", op="regex", value="("),
        dict(field="path", op="starts", value="admin"),
        dict(field="method", op="is", value="GET;"),
    ):
        assert add("Sai", [bad]).status_code == 422, bad
    assert add("Sai", [], "block").status_code == 422
    assert add("Sai", office, "block", "other.example.com").status_code == 422
    saved = json.loads((EDGE / "sites.json").read_text())["rules"]
    assert [r["action"] for r in saved] == ["block", "captcha"]
    assert saved[0]["when"][1]["value"] == "198.51.100.0/24, 203.0.113.5/32"
    first, second = client.get("/api/sites").json()["rules"]
    assert client.post(f"/api/rules/{second['id']}/up", headers=ui).is_success
    saved = json.loads((EDGE / "sites.json").read_text())["rules"]
    assert [r["id"] for r in saved] == [second["id"], first["id"]]
    off = {k: first[k] for k in ("name", "site", "action", "when")} | {"enabled": False}
    assert client.put(f"/api/rules/{first['id']}", headers=ui, json=off).is_success
    assert len(json.loads((EDGE / "sites.json").read_text())["rules"]) == 1
    send(client, dict(source="proxy", ip="192.0.2.77", decision="block", rule=second["id"]))
    item = client.get("/api/overview?mode=live").json()["items"][0]
    assert item["reason"] == "Luật tùy chỉnh · Bot"
    line = json.dumps(dict(ip="192.0.2.1", decision="block", rule=7))
    assert Entry(**parse(line, "proxy")).rule == 7
    # Rules of a website disappear with it.
    assert client.delete("/api/sites/shop.example.com", headers=ui).is_success
    assert [r["id"] for r in client.get("/api/sites").json()["rules"]] == [first["id"]]


def test_built_in_rules_can_be_switched_off(client):
    body = dict(threshold=5, limit=60, automatic=True, disabled=["guess", "slow"])
    assert client.put("/api/config", headers=ui, json=body).is_success
    send(client, *[login("192.0.2.90", f"user{i % 2}") for i in range(8)])
    assert ("ip", "192.0.2.90") not in policies(client)
    body["disabled"] = ["unknown"]
    assert client.put("/api/config", headers=ui, json=body).status_code == 422


def edge(name="sites.json"):
    return json.loads((EDGE / name).read_text())


def test_attack_modules_reach_the_gateway(client):
    catalog = client.get("/api/modules").json()
    assert len(catalog) == 17 and all(m["name"] and m["hint"] for m in catalog)
    body = {"modes": {"sqli": "strict", "xss": "off", "cmdi": "audit"}}
    assert client.put("/api/modules", headers=ui, json=body).is_success
    saved = edge()["modules"]
    assert [saved[k] for k in ("sqli", "xss", "cmdi", "php")] == ["strict", "off", "audit", "balance"]  # fmt: skip
    for bad in ({"other": "off"}, {"sqli": "maybe"}, {}):
        assert client.put("/api/modules", headers=ui, json={"modes": bad}).status_code == 422
    log = [a["detail"] for a in client.get("/api/overview?mode=live").json()["audit"]]
    assert "SQL Injection · Nghiêm ngặt" in log and len(log) == 3


def test_a_module_that_only_records_never_blocks(client):
    config(client)
    body = {"modes": {"sqli": "audit"}}
    assert client.put("/api/modules", headers=ui, json=body).is_success
    seen = dict(source="proxy", path="/s", signal="sqli")
    send(client, *[dict(seen, ip="192.0.2.80")] * 5)
    assert not policies(client)
    item = client.get("/api/overview?mode=live").json()["items"][0]
    assert (item["signal"], item["reason"]) == ("sqli", "Ghi nhận SQL Injection")
    assert client.put("/api/modules", headers=ui, json={"modes": {"sqli": "balance"}}).is_success
    send(client, *[dict(seen, ip="192.0.2.81", decision="block", status=403)] * 2)
    assert ("ip", "192.0.2.81") in policies(client)
    assert client.post("/api/agent/events", headers=agent, json=[dict(seen, ip="192.0.2.82", signal="x")]).status_code == 422  # fmt: skip


def test_rate_limits(client):
    m.upkeep()
    limits = edge()["limits"]
    assert limits["access"]["action"] == "challenge"
    limits["error"]["minutes"] = 7
    assert client.put("/api/limits", headers=ui, json=limits).is_success
    assert edge()["limits"]["error"]["minutes"] == 7
    assert client.put("/api/limits", headers=ui, json={**limits, "error": {**limits["error"], "action": "challenge"}}).status_code == 422  # fmt: skip
    # Automatic blocking by the login rules stays off, a rate limit has its own switch.
    hit = dict(source="proxy", ip="192.0.2.83", status=404, limit="error")
    send(client, hit, hit)
    p = policies(client)["ip", "192.0.2.83"]
    assert p["actor"] == "Giới hạn tần suất" and p["until"] - p["created"] == 420
    assert "192.0.2.83" in edge("policy.json")["blocked"]
    send(client, dict(hit, ip="192.0.2.84", limit="access"))
    assert ("ip", "192.0.2.84") not in policies(client)
    trust = dict(kind="trust", target="192.0.2.85", reason="Văn phòng")
    assert client.post("/api/policies/live", headers=ui, json=trust).is_success
    send(client, dict(hit, ip="192.0.2.85"))
    assert ("ip", "192.0.2.85") not in policies(client)
    assert "192.0.2.85" in edge("policy.json")["trusted"]


def test_statistics(client):
    site(client)
    one = dict(source="proxy", site="shop.example.com")
    send(
        client,
        *[dict(one, ip="192.0.2.86", country="VN")] * 3,
        dict(one, ip="192.0.2.86", country="VN", status=404),
        dict(one, ip="192.0.2.86", country="VN", status=502),
        *[dict(one, ip="192.0.2.87", country="US", path="/a", signal="xss", decision="block", status=403)] * 2,
        dict(one, ip="192.0.2.88", decision="challenge"),
    )  # fmt: skip
    for minutes in (5, 1440, 10080):
        d = client.get(f"/api/overview?mode=live&minutes={minutes}").json()
        assert d["totals"] == dict(requests=8, blocked=2, challenged=1, visitors=3, attackers=1, errors4=1, errors5=1)  # fmt: skip
        assert sum(sum(p[1:]) for p in d["series"]) == 8
    assert sum(d["pulse"]) == 8 and d["origins"] == {"VN": 5, "US": 2}
    assert d["kinds"] == {"xss": 2} and d["targets"] == [["shop.example.com", "/a", 2]]
    assert d["attackers"] == [["192.0.2.87", "US", 2]]
    assert client.get("/api/sites").json()["sites"][0]["today"] == [8, 2]
    found = client.get("/api/attacks").json()
    assert [(g["ip"], g["count"], g["blocked"]) for g in found["groups"]] == [("192.0.2.87", 2, 2)]
    assert found["groups"][0]["reasons"] == ["Chặn Cross-site Scripting (XSS)"]
    assert len(found["logs"]) == 2
    assert not client.get("/api/attacks?signal=sqli").json()["logs"]
    assert not client.get("/api/attacks?ip=192.0.2.8%25").json()["logs"]
    demo = client.get("/api/overview?minutes=1440").json()
    assert demo["totals"]["requests"] == sum(sum(p[1:]) for p in demo["series"])


def test_country_rules(client):
    def add(value, op="is"):
        when = [dict(field="country", op=op, value=value)]
        return client.post("/api/rules", headers=ui, json=dict(name="Quốc gia", action="allow", when=when))  # fmt: skip

    assert add("vn, ru").is_success
    assert edge()["rules"][0]["when"][0]["value"] == "VN, RU"
    assert add("Việt Nam").status_code == add("VN", "has").status_code == 422
