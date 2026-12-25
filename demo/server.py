"""AccessGuard demo backend: a small website that shows its own load in real time.

Standard library only. Every page view burns a few milliseconds of CPU (DEMO_WORK_MS)
to stand in for a real application, so a flood is visible on the charts.
"""

import asyncio, hashlib, ipaddress, json, os, resource, sys, time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HOST = os.environ.get("DEMO_HOST", "127.0.0.1")
PORT = int(os.environ.get("DEMO_PORT", "8088"))
WORK_MS = float(os.environ.get("DEMO_WORK_MS", "3"))
CPU_LIMIT = float(os.environ.get("DEMO_CPU_LIMIT", "1.5"))  # cores, same as CPUQuota
RAM_LIMIT = int(os.environ.get("DEMO_RAM_LIMIT_MB", "256"))
GATEWAYS = {x.strip() for x in os.environ.get("DEMO_GATEWAYS", "").split(",") if x.strip()}
MAX_CONNECTIONS, MAX_QUEUE, MAX_VIEWERS = 500, 64, 30
HISTORY = 180
PAGE = (Path(__file__).parent / "index.html").read_bytes()
REASONS = {200: "OK", 400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed",
           413: "Content Too Large", 503: "Service Unavailable"}  # fmt: skip

pool = ThreadPoolExecutor(2)
recent = deque(maxlen=40)
history = deque(maxlen=HISTORY)
addresses = deque(maxlen=60)  # one Counter per second
viewers = set()
total = Counter()
now = Counter()
seen = Counter()
connections = queued = 0
rounds = 1000


def work():
    hashlib.pbkdf2_hmac("sha256", b"accessguard", b"demo", rounds)


def calibrate():
    global rounds
    start = time.perf_counter()
    hashlib.pbkdf2_hmac("sha256", b"accessguard", b"demo", 50000)
    rounds = max(1, int(50000 * WORK_MS / 1000 / (time.perf_counter() - start)))


def mask(ip):
    """The page may be public, so visitors only see part of an address."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "?"
    if a.version == 6:
        return ":".join(a.exploded.split(":")[:3]) + ":…"
    return ".".join(str(a).split(".")[:3]) + ".x"


def client(peer, headers):
    """Address headers count only when the connection comes from the gateway."""
    if peer in GATEWAYS:
        for name in ("proxy-real-ip", "x-real-ip"):
            try:
                return str(ipaddress.ip_address(headers.get(name, "").strip())), True
            except ValueError:
                pass
        return peer, True
    return peer, False


def record(ip, guarded, method, path, status, ms):
    now["requests"] += 1
    now["guarded" if guarded else "direct"] += 1
    now["ms"] += ms
    if status >= 500:
        now["errors"] += 1
    if ip in seen or len(seen) < 2000:
        seen[ip] += 1
    recent.appendleft([int(time.time()), mask(ip), method[:8], path[:80], status, guarded, round(ms, 1)])


def head(status, kind, length=None, extra=""):
    size = "" if length is None else f"Content-Length: {length}\r\n"
    return (
        f"HTTP/1.1 {status} {REASONS[status]}\r\nContent-Type: {kind}; charset=utf-8\r\n{size}"
        "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        f"connect-src 'self'; img-src data:; frame-ancestors 'none'\r\n{extra}\r\n"
    ).encode()


async def answer(method, path):
    global queued
    if method not in ("GET", "HEAD", "POST"):
        return 405, "text/plain", b"Method not allowed\n"
    if path == "/health":
        return 200, "text/plain", b"ok\n"
    if path not in ("/", "/login", "/search"):
        return 404, "text/plain", "Không tìm thấy trang\n".encode()
    if queued >= MAX_QUEUE:
        return 503, "text/plain", "Máy chủ quá tải\n".encode()
    queued += 1
    try:
        await asyncio.get_running_loop().run_in_executor(pool, work)
    finally:
        queued -= 1
    if path == "/":
        return 200, "text/html", PAGE
    return 200, "text/plain", b"ok\n"


async def stream(reader, writer):
    """Live figures. One long response, so watching does not add requests."""
    if len(viewers) >= MAX_VIEWERS:
        writer.write(head(503, "text/plain", 0, "Connection: close\r\n"))
        return
    box = asyncio.Queue(2)
    viewers.add(box)
    try:
        writer.write(head(200, "text/event-stream", None, "X-Accel-Buffering: no\r\nConnection: close\r\n"))
        first = {"history": list(history), **snapshot()}
        writer.write(b"data: " + json.dumps(first).encode() + b"\n\n")
        while True:
            await asyncio.wait_for(writer.drain(), 10)
            writer.write(await box.get())
    finally:
        viewers.discard(box)


async def serve(reader, writer):
    global connections
    peer = writer.get_extra_info("peername")[0]
    if connections >= MAX_CONNECTIONS:
        now["dropped"] += 1
        writer.close()
        return
    connections += 1
    try:
        while True:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            start = time.perf_counter()
            lines = raw.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            headers = {}
            for line in lines[1:]:
                key, _, value = line.partition(":")
                headers[key.strip().lower()] = value.strip()
            ip, guarded = client(peer, headers)
            if len(parts) != 3 or "transfer-encoding" in headers:
                status, kind, body, method, path = 400, "text/plain", b"Bad request\n", "?", "?"
            else:
                method, target = parts[0], parts[1]
                path = target.split("?")[0]
                if path == "/stream" and method == "GET":
                    return await stream(reader, writer)
                size = headers.get("content-length", "0")
                if not size.isdecimal() or int(size) > 65536:
                    status, kind, body = 413, "text/plain", b"Too large\n"
                else:
                    if int(size):
                        await asyncio.wait_for(reader.readexactly(int(size)), 10)
                    status, kind, body = await answer(method, path)
            close = status in (400, 413) or headers.get("connection", "").lower() == "close" or lines[0].endswith("1.0")
            writer.write(head(status, kind, len(body), "Connection: close\r\n" if close else ""))
            if method != "HEAD":
                writer.write(body)
            await asyncio.wait_for(writer.drain(), 10)
            if path != "/health":
                record(ip, guarded, method, path, status, (time.perf_counter() - start) * 1000)
            if close:
                return
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
        pass
    finally:
        connections -= 1
        writer.close()


def machine_cpu():
    """Busy and total jiffies of the whole server. Linux only."""
    try:
        v = [int(x) for x in Path("/proc/stat").read_text().split("\n")[0].split()[1:9]]
        return sum(v) - v[3] - v[4], sum(v)
    except OSError:
        return None


def machine_ram():
    try:
        m = {k: int(v.split()[0]) for k, v in (x.split(":") for x in Path("/proc/meminfo").read_text().splitlines())}
        return round((m["MemTotal"] - m["MemAvailable"]) / 1024), round(m["MemTotal"] / 1024)
    except OSError:
        return None, None


def own_ram():
    try:
        return round(int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1048576, 1)
    except OSError:
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(peak / (1048576 if sys.platform == "darwin" else 1024), 1)


def snapshot():
    last_minute = Counter()
    for c in addresses:
        last_minute.update(c)
    return {
        "recent": list(recent),
        "top": [[mask(ip), n] for ip, n in last_minute.most_common(5)],
        "total": dict(total),
        "connections": connections,
        "limits": {"cpu": CPU_LIMIT, "ram": RAM_LIMIT, "work": WORK_MS, "cores": os.cpu_count()},
    }


async def sample():
    global now, seen
    cpu, wall, box = time.process_time(), time.monotonic(), machine_cpu()
    while True:
        await asyncio.sleep(1)
        cpu2, wall2, box2 = time.process_time(), time.monotonic(), machine_cpu()
        took = wall2 - wall
        done, now = now, Counter()
        addresses.append(seen)
        seen = Counter()
        total.update({k: done[k] for k in ("requests", "guarded", "direct", "errors", "dropped")})
        host = None
        if box and box2 and box2[1] > box[1]:
            host = round(100 * (box2[0] - box[0]) / (box2[1] - box[1]), 1)
        used, size = machine_ram()
        point = {
            "t": int(time.time()),
            "guarded": round(done["guarded"] / took, 1),
            "direct": round(done["direct"] / took, 1),
            "errors": round((done["errors"] + done["dropped"]) / took, 1),
            "ms": round(done["ms"] / done["requests"], 1) if done["requests"] else None,
            "cpu": round(min(100, 100 * (cpu2 - cpu) / took / CPU_LIMIT), 1),
            "ram": own_ram(),
            "hostCpu": host,
            "hostRam": used,
            "hostRamMax": size,
        }
        cpu, wall, box = cpu2, wall2, box2
        history.append(point)
        if viewers:
            data = b"data: " + json.dumps({"point": point, **snapshot()}).encode() + b"\n\n"
            for box_ in list(viewers):
                if not box_.full():
                    box_.put_nowait(data)


async def main():
    calibrate()
    server = await asyncio.start_server(serve, HOST, PORT, limit=8192, backlog=256)
    task = asyncio.create_task(sample())
    async with server:
        await asyncio.gather(server.serve_forever(), task)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
