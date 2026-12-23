"""One-shot or tail collection with a local checkpoint. No raw log lines leave the agent."""

import argparse, os, sys, time, json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import httpx
from accessguard.parsers.logs import expand
from accessguard.parsers.tail import Tail
from accessguard.schema import Entry

BATCH = 500


def events(lines, source, site):
    out = []
    for line in lines:
        try:
            for item in expand(line, source):
                item.setdefault("site", site)
                out.append(Entry(**item).model_dump(mode="json"))
        except (ValueError, TypeError):
            print("Bỏ qua dòng không hợp lệ", file=sys.stderr)
    return out


def send(client, batch, retry):
    """Wait for an unavailable API in follow mode. A rejected key or batch is final."""
    wait = 1
    while True:
        try:
            result = client.post("/api/agent/events", json=batch)
            if result.status_code < 500:
                result.raise_for_status()
                return result.json()
            error = f"HTTP {result.status_code}"
        except httpx.TransportError as e:
            error = type(e).__name__
        if not retry:
            raise SystemExit(f"Không gửi được sự kiện: {error}")
        print(f"API chưa sẵn sàng ({error}), thử lại sau {wait} giây", file=sys.stderr)
        time.sleep(wait)
        wait = min(30, wait * 2)


def save(path, state):
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(json.dumps(state))
    tmp.replace(path)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("source", choices=["nginx", "ssh", "app"])
    p.add_argument("file", type=Path)
    p.add_argument("--follow", action="store_true")
    p.add_argument("--url", default="http://127.0.0.1:8765")
    p.add_argument("--site", default="localhost")
    p.add_argument(
        "--checkpoint", type=Path, help="Remember successful reads across restarts"
    )
    a = p.parse_args()
    name = dict(file=str(a.file.resolve()), source=a.source)
    tail = Tail(a.file)
    if a.checkpoint and a.checkpoint.exists():
        state = json.loads(a.checkpoint.read_text())
        if state["file"] == name["file"] and state["source"] == a.source:
            tail = Tail(a.file, state["inode"], state["pos"])
    if not a.follow and not a.file.exists():
        raise SystemExit(f"Không tìm thấy {a.file}")
    with httpx.Client(
        base_url=a.url,
        trust_env=False,
        headers={"X-Agent-Key": os.environ["KEM_AGENT_TOKEN"]},
        timeout=15,
    ) as client:
        while True:
            before = (tail.inode, tail.pos)
            lines = tail.read(BATCH, partial=not a.follow)
            batch = events(lines, a.source, a.site)
            # Folded sshd lines may expand beyond the API limit of 1,000.
            for i in range(0, len(batch), 1000):
                print(send(client, batch[i : i + 1000], a.follow), flush=True)
            if a.checkpoint and (tail.inode, tail.pos) != before:
                save(a.checkpoint, dict(**name, inode=tail.inode, pos=tail.pos))
            if not lines:
                # An empty read may only mean a rotated file is finished.
                if (tail.inode, tail.pos) != before:
                    continue
                if not a.follow:
                    break
                time.sleep(1)


if __name__ == "__main__":
    main()
