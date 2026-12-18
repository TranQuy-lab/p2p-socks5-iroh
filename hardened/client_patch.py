"""client_patch.py — Các đoạn vá bảo mật & vòng đời cho client.py (bản đã rà soát).

Cách tích hợp vào client.py:
  1. Thay HTML_UI gốc bằng `apply_csrf_hook(HTML_UI)` — chèn meta token và bọc fetch().
  2. Thay open_app_window() bằng open_app_window_safe().
  3. Thay make_handler() bằng make_hardened_handler(); main() theo main_safe().
"""
from __future__ import annotations

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import threading
import webbrowser

MAX_POST_BYTES = 16 * 1024
CSRF_TOKEN = secrets.token_urlsafe(32)

# JS nhỏ gắn token vào mọi fetch() nội bộ; chỉ hoạt động trong Dashboard.
CSRF_JS = """<script>
(function () {
  var meta = document.querySelector('meta[name="csrf-token"]');
  if (!meta) return;
  var token = meta.getAttribute('content');
  var origFetch = window.fetch.bind(window);
  window.fetch = function (url, opts) {
    opts = Object.assign({}, opts || {});
    var h = new Headers(opts.headers || {});
    h.set('X-CSRF-Token', token);
    opts.headers = h;
    return origFetch(url, opts);
  };
})();
</script>
"""


def apply_csrf_hook(html_template: str) -> str:
    """Nhúng token vào HTML_UI (giữ nguyên chỗ __CSRF_TOKEN__ để handler thay thật)."""
    if 'name="csrf-token"' not in html_template:
        meta = '<meta name="csrf-token" content="__CSRF_TOKEN__">\n'
        html_template = html_template.replace("<head>", "<head>\n" + meta, 1)
    if "X-CSRF-Token" not in html_template:
        html_template = html_template.replace("</body>", CSRF_JS + "</body>", 1)
    return html_template


def open_app_window_safe(url: str):
    """Kiểm tra biến môi trường không rỗng trước khi ghép Path (tránh đường dẫn tương đối)."""
    candidates = []
    for env_key in ("ProgramFiles(x86)", "ProgramFiles"):
        base = os.environ.get(env_key, "").strip()
        if base:
            candidates.append(Path(base) / "Microsoft/Edge/Application/msedge.exe")
    for exe in candidates:
        if exe.is_file():
            subprocess.Popen([str(exe), f"--app={url}", "--window-size=540,780"])
            return
    webbrowser.open(url)


def make_hardened_handler(engine, ui_port: int, html_template: str, server_ref: list):
    """Handler HTTP cục bộ đã vá CSRF, Origin, Content-Length và kiểu dữ liệu JSON."""
    allowed_hosts = {f"127.0.0.1:{ui_port}", f"localhost:{ui_port}"}
    allowed_origins = {f"http://127.0.0.1:{ui_port}", f"http://localhost:{ui_port}"}
    rendered_html = html_template.replace("__CSRF_TOKEN__", CSRF_TOKEN).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _check_host(self) -> bool:
            return self.headers.get("Host", "") in allowed_hosts

        def _check_csrf(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is not None and origin not in allowed_origins:
                return False
            token = self.headers.get("X-CSRF-Token", "")
            return hmac.compare_digest(token, CSRF_TOKEN)

        def _send(self, code: int, ctype: str, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._check_host():
                return self._send(403, "text/plain", b"Forbidden")
            if self.path == "/":
                return self._send(200, "text/html; charset=utf-8", rendered_html)
            if self.path == "/api/status":
                data = json.dumps(engine.get_state_copy(), ensure_ascii=False).encode("utf-8")
                return self._send(200, "application/json; charset=utf-8", data)
            self._send(404, "text/plain", b"Not Found")

        def do_POST(self):
            if not self._check_host() or not self._check_csrf():
                return self._send(403, "text/plain", b"Forbidden")
            try:
                length = int(self.headers.get("Content-Length", "0") or 0)
            except ValueError:
                return self._send(400, "text/plain", b"Bad Content-Length")
            if length < 0 or length > MAX_POST_BYTES:
                return self._send(413, "text/plain", b"Payload Too Large")
            body = self.rfile.read(length) if length > 0 else b""

            if self.path == "/api/start":
                try:
                    payload = json.loads(body.decode("utf-8")) if body else {}
                except Exception:
                    return self._send(400, "text/plain", b"Invalid JSON")
                if not isinstance(payload, dict):
                    return self._send(400, "text/plain", b"Expected JSON Object")
                secret = payload.get("secret")
                if secret is not None and not isinstance(secret, str):
                    return self._send(400, "text/plain", b"Invalid secret")
                engine.start(secret, payload.get("port"))
                return self._send(200, "application/json", b'{"ok":true}')

            if self.path == "/api/stop":
                engine.stop()
                return self._send(200, "application/json", b'{"ok":true}')

            if self.path == "/api/refresh-ip":
                engine.refresh_ips_async()
                return self._send(200, "application/json", b'{"ok":true}')

            if self.path == "/api/quit":
                self._send(200, "application/json", b'{"ok":true}')

                def _shutdown():
                    engine.shutdown()
                    if server_ref:
                        server_ref[0].shutdown()

                threading.Thread(target=_shutdown, daemon=True).start()
                return

            self._send(404, "text/plain", b"Not Found")

    return Handler


def main_safe(ui_port: int, engine_cls, html_template: str):
    """Bind cổng HTTP TRƯỚC, chỉ tạo ClientEngine khi cổng còn trống."""
    url = f"http://127.0.0.1:{ui_port}"
    server_ref: list[ThreadingHTTPServer] = []
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", ui_port), BaseHTTPRequestHandler)
    except OSError:
        open_app_window_safe(url)
        return

    engine = engine_cls()
    httpd.RequestHandlerClass = make_hardened_handler(engine, ui_port, html_template, server_ref)
    server_ref.append(httpd)
    engine.add_log("info", 'Ứng dụng đã sẵn sàng. Bấm "BẬT PROXY NGAY" để kết nối Máy 2.')
    engine.refresh_ips_async()
    threading.Timer(0.4, open_app_window_safe, args=(url,)).start()
    try:
        httpd.serve_forever()
    finally:
        engine.shutdown()
        httpd.server_close()
