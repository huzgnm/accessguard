"""Private, single-tenant employee portal. Only binds to the SSH origin listener."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlencode
from urllib.request import Request, urlopen
from pathlib import Path
from html import escape
from contextlib import closing
import hashlib, hmac, ipaddress, json, os, secrets, sqlite3, threading, time

ROOT = Path(os.environ.get("PORTAL_ROOT", "/var/lib/kemportal"))
API = "http://127.0.0.1:18765/api/agent/"
TOKEN = os.environ["KEM_AGENT_TOKEN"]
USER = json.loads((ROOT / "employee.json").read_text())
sessions = {}
lock = threading.Lock()
db = ROOT / "portal.db"
with closing(sqlite3.connect(db)) as c:
    c.execute(
        "CREATE TABLE IF NOT EXISTS tickets (id INTEGER PRIMARY KEY, subject TEXT NOT NULL, created INTEGER NOT NULL)"
    )
    c.commit()


def api(path, body=None):
    req = Request(
        API + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "X-Agent-Key": TOKEN},
    )
    with urlopen(req, timeout=5) as r:
        return json.load(r)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, code, content="", cookie=None, location=None):
        html = (
            """<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Cổng nhân viên · Northwind Lab</title><style>*{box-sizing:border-box}body{margin:0;background:#f1f5fa;color:#162741;font:15px system-ui}
        header{background:#102336;color:white;padding:22px 6%;font-weight:650}header span{float:right;color:#65e5c2}main{margin:8vh auto;width:min(92%,640px);border-radius:18px;padding:34px;background:#fff;box-shadow:0 12px 40px #1023360c}
        input,button{font:inherit;padding:12px;border-radius:8px;border:1px solid #bbcadd}input{display:block;width:100%;margin:8px 0 20px}button{background:#006958;color:white;border:0;cursor:pointer}p{color:#506783;line-height:1.6}small{color:#087461;font-weight:650;letter-spacing:1px}li{padding:14px 0;border-bottom:1px solid #dee6ee}h1{letter-spacing:-1px}a{color:#066a63}</style>
        <header>Northwind Lab <span>AccessGuard</span></header><main>"""
            + content
            + "</main></html>"
        )
        data = html.encode()
        self.send_response(code)
        for k, v in [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Content-Length", str(len(data))),
            ("Cache-Control", "no-store"),
            (
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            ),
            ("X-Content-Type-Options", "nosniff"),
        ]:
            self.send_header(k, v)
        if cookie is not None:
            self.send_header(
                "Set-Cookie",
                f"kem_portal={cookie}; Max-Age={3600 if cookie else 0}; HttpOnly; Secure; SameSite=Strict; Path=/",
            )
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def handle_request(self):
        if self.path == "/health":
            return self.reply(200, "Northwind Lab · OK")
        ip = str(ipaddress.ip_address(self.headers.get("Proxy-Real-IP", "127.0.0.1")))
        jar = SimpleCookie(self.headers.get("Cookie", ""))
        sid = jar["kem_portal"].value if "kem_portal" in jar else ""
        with lock:
            for k in list(sessions):
                if sessions[k][0] < time.time():
                    del sessions[k]
            session = sessions.get(sid)
        body = {}
        if self.command == "POST":
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048:
                return self.reply(400, "Yêu cầu không hợp lệ")
            body = {
                k: v[0]
                for k, v in parse_qs(
                    self.rfile.read(size).decode(), max_num_fields=6
                ).items()
            }
        if self.path == "/login" and self.command == "POST":
            username = body.get("user", "")[:80]
            allowed = api("decision?" + urlencode({"ip": ip, "user": username}))[
                "allow"
            ]
            actual = hashlib.scrypt(
                body.get("password", "").encode(),
                salt=bytes.fromhex(USER["salt"]),
                n=16384,
                r=8,
                p=1,
            ).hex()
            valid = hmac.compare_digest(USER["hash"], actual) and username == "employee"
            code = 403 if not allowed else (200 if valid else 401)
            api(
                "events",
                [
                    dict(
                        source="app",
                        site="localhost",
                        method="POST",
                        ip=ip,
                        path="/login",
                        user=username,
                        status=code,
                        decision="block" if code != 200 else "allow",
                    )
                ],
            )
            if code != 200:
                return self.reply(
                    code,
                    '<h1>Không thể đăng nhập</h1><p>Hãy kiểm tra thông tin hoặc liên hệ quản trị viên.</p><a href="/">Quay lại</a>',
                )
            key = secrets.token_urlsafe(32)
            with lock:
                sessions[key] = (time.time() + 3600, secrets.token_urlsafe(24))
            return self.reply(303, cookie=key, location="/")
        if not session:
            if self.path != "/":
                return self.reply(404, "Không tìm thấy trang")
            return self.reply(
                200,
                '<small>CỔNG NHÂN VIÊN</small><h1>Đăng nhập nội bộ</h1><p>Gửi yêu cầu hỗ trợ và theo dõi phiếu của bạn.</p><form method="post" action="/login"><label>Tài khoản<input name="user" required autocomplete="username"></label><label>Mật khẩu<input type="password" name="password" required autocomplete="current-password"></label><button>Đăng nhập</button></form>',
            )
        csrf = '<input type="hidden" name="csrf" value="' + session[1] + '">'
        if self.command == "POST":
            if not hmac.compare_digest(
                body.get("csrf", "").encode(), session[1].encode()
            ):
                return self.reply(403, "Biểu mẫu đã hết hạn")
            if self.path == "/logout":
                with lock:
                    sessions.pop(sid, None)
                return self.reply(303, cookie="", location="/")
            if self.path != "/tickets":
                return self.reply(404, "Không tìm thấy trang")
            subject = body.get("subject", "").strip()
            if not 1 <= len(subject) <= 150:
                return self.reply(422, "Nội dung không hợp lệ")
            with closing(sqlite3.connect(db)) as c:
                c.execute(
                    "INSERT INTO tickets(subject,created) VALUES (?,?)",
                    (subject, int(time.time())),
                )
                c.commit()
            return self.reply(303, location="/")
        if self.path != "/":
            return self.reply(404, "Không tìm thấy trang")
        with closing(sqlite3.connect(db)) as c:
            items = "".join(
                f"<li>#{i} · {escape(name)} — Đã tiếp nhận</li>"
                for i, name in c.execute(
                    "SELECT id,subject FROM tickets ORDER BY id DESC LIMIT 15"
                )
            )
        return self.reply(
            200,
            f'<small>NHÂN VIÊN · EMPLOYEE</small><h1>Yêu cầu hỗ trợ</h1><form method="post" action="/tickets">{csrf}<label>Tiêu đề yêu cầu<input name="subject" maxlength="150" required placeholder="Ví dụ: Cấp màn hình làm việc"></label><button>Gửi yêu cầu</button></form><h2>Phiếu gần đây</h2><ul>{items}</ul><form method="post" action="/logout">{csrf}<button>Đăng xuất</button></form>',
        )

    def do_GET(self):
        try:
            self.handle_request()
        except (OSError, ValueError, KeyError):
            self.reply(503, "Dịch vụ tạm thời không sẵn sàng")

    do_POST = do_GET


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 18082), Handler).serve_forever()
