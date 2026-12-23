"""Measure the running service: ingestion rate over HTTP and real time to block.

Starts a private API on a free port with its own temporary state, sends labelled test
events through the same endpoint the collectors use, then stops it.
"""

import argparse, json, os, secrets, shutil, socket, statistics, subprocess, sys, tempfile, time
from pathlib import Path
import httpx
from replay import ROOT, load


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--data", type=Path, default=ROOT / ".runtime/dataset/seed1/test")
    p.add_argument("--events", type=int, default=60000)
    p.add_argument("--database", help="SQLAlchemy URL of an EMPTY database, default SQLite")  # fmt: skip
    p.add_argument("--json", type=Path)
    a = p.parse_args()
    work, port, token = tempfile.mkdtemp(), free_port(), secrets.token_hex(16)
    env = {**os.environ, "KEM_RUNTIME": work, "KEM_AGENT_TOKEN": token, "KEM_LOCAL_DEMO": "1"}  # fmt: skip
    env.pop("DATABASE_URL", None)
    if a.database:
        env["DATABASE_URL"] = a.database
    api = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "accessguard.main:app", "--port", str(port), "--no-access-log", "--log-level", "warning"],
        cwd=ROOT / "backend", env=env,
    )  # fmt: skip
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=60,
                          headers={"X-Agent-Key": token, "X-Kem": "dashboard"}) as c:  # fmt: skip
            for _ in range(120):
                try:
                    if c.get("/api/health").is_success:
                        break
                except httpx.TransportError:
                    time.sleep(0.25)
            events = load(a.data)[: a.events]
            shift = (
                int(time.time()) - events[-1].ts - 3600
            )  # recent, but too old to block
            body = [{**e.model_dump(mode="json"), "ts": e.ts + shift} for e in events]
            batches = [
                json.dumps(body[i : i + 1000]) for i in range(0, len(body), 1000)
            ]
            times = []
            began = time.perf_counter()
            for b in batches:
                t = time.perf_counter()
                c.post("/api/agent/events", content=b, headers={"Content-Type": "application/json"}).raise_for_status()  # fmt: skip
                times.append(time.perf_counter() - t)
            total = time.perf_counter() - began
            # Fill the last hour, otherwise the dashboard query has nothing to count.
            stamp = int(time.time())
            for i in range(0, 20000, 1000):
                part = [{**body[j], "ts": stamp - 3500 + j * 3000 // 20000} for j in range(i, i + 1000)]  # fmt: skip
                c.post("/api/agent/events", json=part).raise_for_status()
            seen = c.get("/api/overview?mode=live&minutes=60").json()["series"]
            stored = sum(sum(row[1:]) for row in seen)
            overview = []
            for _ in range(10):
                t = time.perf_counter()
                c.get("/api/overview?mode=live&minutes=60").raise_for_status()
                overview.append(time.perf_counter() - t)
            result = dict(
                database=c.get("/api/overview?mode=live").json()["database"],
                events=len(body), rate=len(body) / total,
                batch_p95_ms=1000 * statistics.quantiles(times, n=20)[-1],
                last_hour=stored,
                overview_ms=1000 * statistics.median(overview),
            )  # fmt: skip
            c.put("/api/config", json=dict(threshold=5, limit=60, automatic=True)).raise_for_status()  # fmt: skip
            # One guess per second, as a collector would deliver them.
            ip, began = "203.0.113.77", time.time()
            for n in range(1, 31):
                c.post("/api/agent/events", json=[dict(source="ssh", ip=ip, path="sshd", method="SSH", user="root", status=401)]).raise_for_status()  # fmt: skip
                if not c.get("/api/agent/decision", params=dict(ip=ip)).json()["allow"]:
                    break
                time.sleep(1)
            audit = c.get("/api/overview?mode=live").json()["audit"]
            row = next(x for x in audit if ip in x["detail"])
            result.update(block_seconds=time.time() - began, block_attempts=n, audit=row["detail"])  # fmt: skip
            print(json.dumps(result, indent=1, ensure_ascii=False))
            if a.json:
                a.json.write_text(json.dumps(result, indent=1, ensure_ascii=False))
    finally:
        api.terminate()
        api.wait(10)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
