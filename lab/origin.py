from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Server(ThreadingHTTPServer):
    # The default of 5 resets connections when several visitors arrive at once.
    request_queue_size = 128


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = """<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>AccessGuard Lab</title><style>body{background:#070c18;color:#dae6ff;font:16px system-ui;display:grid;place-content:center;min-height:100vh;margin:0}main{padding:32px;max-width:520px}small{color:#53e7bd;letter-spacing:2px}h1{font-size:40px;letter-spacing:-2px}a{color:#66d5ff}</style><main><small>ACCESSGUARD / LOCAL ORIGIN</small><h1>Đã đến máy chủ ứng dụng.</h1><p>Yêu cầu đã được chuyển tiếp qua proxy của phòng lab.</p><a href="/status">Xem trạng thái</a></main></html>""".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


Server(("127.0.0.1", 18082), Origin).serve_forever()
