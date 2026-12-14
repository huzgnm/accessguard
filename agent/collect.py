"""One-shot or tail collection with a local checkpoint. No raw log lines leave the agent."""

import argparse, os, sys, time, json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import httpx
from accessguard.parsers.logs import parse
from accessguard.main import Entry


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
    token = os.environ["KEM_AGENT_TOKEN"]
    pos = inode = 0
    if a.checkpoint and a.checkpoint.exists():
        state = json.loads(a.checkpoint.read_text())
        if state["file"] == str(a.file.resolve()) and state["source"] == a.source:
            inode, pos = state["inode"], state["pos"]
    with httpx.Client(
        base_url=a.url, trust_env=False, headers={"X-Agent-Key": token}, timeout=15
    ) as client:
        while True:
            stat = a.file.stat()
            if stat.st_ino != inode or stat.st_size < pos:
                pos = 0
                inode = stat.st_ino
            batch = []
            with a.file.open("rb") as f:
                f.seek(pos)
                for _ in range(500):
                    line = f.readline()
                    if not line or (a.follow and not line.endswith(b"\n")):
                        break
                    pos = f.tell()
                    try:
                        item = parse(line.decode("utf8"), a.source)
                        if item:
                            item.setdefault("site", a.site)
                            batch.append(Entry(**item).model_dump(mode="json"))
                    except (ValueError, TypeError, AttributeError):
                        print("Bỏ qua dòng không hợp lệ", file=sys.stderr)
            if batch:
                result = client.post("/api/agent/events", json=batch)
                result.raise_for_status()
                print(result.json())
            if a.checkpoint and (batch or not a.checkpoint.exists()):
                tmp = a.checkpoint.with_suffix(".new")
                tmp.write_text(
                    json.dumps(
                        dict(
                            file=str(a.file.resolve()),
                            source=a.source,
                            inode=inode,
                            pos=pos,
                        )
                    )
                )
                tmp.replace(a.checkpoint)
            if pos >= stat.st_size and not a.follow:
                break
            if not batch:
                time.sleep(1)


if __name__ == "__main__":
    main()
