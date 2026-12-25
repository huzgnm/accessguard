"""Start the local lab. All processes share a lifecycle and bind only to loopback."""

import os, socket, secrets, subprocess, signal, time, json, urllib.request
from pathlib import Path

root = Path(__file__).resolve().parents[1]
runtime = root / ".runtime"
edge = runtime / "edge"
python = root / "backend/.venv/bin/python"
children = []


def start(args, cwd, log):
    with (runtime / log).open("ab") as stream:
        children.append(
            subprocess.Popen(
                args,
                cwd=cwd,
                stdout=stream,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        )


def stop(*_):
    raise SystemExit(0)


def check():
    for child in children:
        if child.poll() is not None:
            raise SystemExit("Dịch vụ đã dừng. Xem .runtime/*.log")


def main():
    if (
        not (runtime / "kem-edge").is_file()
        or not (root / "dashboard/dist/index.html").is_file()
    ):
        raise SystemExit("Chạy scripts/setup.sh trước.")
    for port in [8765, 18080, 18081, 18082, 18443]:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                raise SystemExit(f"Cổng {port} đang bận")
    os.umask(0o077)
    key = runtime / "agent.key"
    if not key.exists():
        key.write_text(secrets.token_urlsafe(36))
    os.environ.setdefault("KEM_AGENT_TOKEN", key.read_text().strip())
    os.environ["KEM_LOCAL_DEMO"] = "1"
    # Lets the dashboard add a test website that points to the sample application.
    os.environ.setdefault("KEM_LOCAL_BACKENDS", "127.0.0.1:18082")
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    start(
        [
            python,
            "-m",
            "uvicorn",
            "accessguard.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8765",
            "--no-access-log",
        ],
        root / "backend",
        "api.log",
    )
    for _ in range(240):
        check()
        try:
            with urllib.request.urlopen(
                "http://127.0.0.1:8765/api/health", timeout=2
            ) as r:
                if json.load(r).get("ready"):
                    break
        except OSError:
            time.sleep(0.25)
    else:
        raise SystemExit("API chưa sẵn sàng sau 60 giây.")
    start([python, root / "lab/origin.py"], root, "origin.log")
    start([runtime / "kem-edge"], edge, "edge.log")
    for _ in range(60):
        check()
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", 18443)) == 0:
                break
        time.sleep(0.25)
    else:
        raise SystemExit("Proxy chưa sẵn sàng.")
    print("AccessGuard • http://127.0.0.1:8765 • Ctrl+C để dừng", flush=True)
    while True:
        check()
        time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    finally:
        for p in reversed(children):
            if p.poll() is None:
                p.terminate()
        for p in children:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
