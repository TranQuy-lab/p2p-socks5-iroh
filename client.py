"""Máy 1 — client + Local Dashboard điều khiển proxy P2P iroh.

- Bấm BẬT/TẮT PROXY ngay trên giao diện (tự động mở bằng Edge ở chế độ app).
- Chỉ cần chung một chuỗi SECRET với Máy 2; hai bên tự tìm nhau qua mạng P2P
  (discovery + relay của preset_n0), không cần copy/paste ticket.
- Xác thực 2 chiều bằng khóa Ed25519 dẫn xuất từ SECRET.
"""

from __future__ import annotations

import asyncio
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

import iroh

# ==========================================
# CẤU HÌNH MẶC ĐỊNH
# ==========================================
UI_PORT = 8787
DEFAULT_SECRET = "MatKhauRiengCuaToi2026!#@"
DEFAULT_PROXY_PORT = 1080
AUTO_START = False  # Đổi thành True nếu muốn mở app là tự kết nối luôn

APP_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent
CONFIG_FILE = APP_DIR / "client_config.json"


def load_config() -> dict:
    cfg = {"secret": DEFAULT_SECRET, "port": DEFAULT_PROXY_PORT}
    try:
        if CONFIG_FILE.exists():
            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(data.get("secret"), str) and data["secret"]:
                cfg["secret"] = data["secret"]
            if isinstance(data.get("port"), int) and 1 <= data["port"] <= 65535:
                cfg["port"] = data["port"]
    except Exception:
        pass
    return cfg


def save_config(secret: str, port: int):
    try:
        CONFIG_FILE.write_text(
            json.dumps({"secret": secret, "port": port}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    except Exception:
        pass


# ==========================================
# 1. SINH KHÓA KHỚP 100% VỚI server.py
# ==========================================
def derive_credentials(secret: str):
    """Dẫn xuất seed client, EndpointId của Máy 2 và ALPN dùng chung."""
    server_seed = hashlib.sha256(f"p2p-proxy-server:{secret}".encode("utf-8")).digest()
    client_seed = hashlib.sha256(f"p2p-proxy-client:{secret}".encode("utf-8")).digest()
    alpn_hash = hashlib.sha256(f"p2p-proxy-alpn:{secret}".encode("utf-8")).hexdigest()[:16]
    alpn = f"p2p-socks5/{alpn_hash}".encode("ascii")
    server_id = iroh.SecretKey.from_bytes(server_seed).public()  # EndpointId = khóa công khai
    return client_seed, server_id, alpn


async def bind_client_endpoint(client_seed: bytes):
    opts = iroh.EndpointOptions(preset=iroh.preset_n0(), secret_key=client_seed)
    return await iroh.Endpoint.bind(opts)


def make_server_target(server_id):
    """Địa chỉ đích chỉ gồm EndpointId; iroh tự tìm đường (DNS/pkarr + relay)."""
    return iroh.EndpointAddr(server_id, None, [])


# ==========================================
# 2. KIỂM TRA IP GỐC & IP THOÁT QUA MÁY 2
# ==========================================
def fetch_direct_ip_sync() -> str:
    try:
        req = urllib.request.Request("https://api.ipify.org?format=json", headers={"User-Agent": "P2P-Proxy/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8")).get("ip") or "Không xác định"
    except Exception:
        return "Không xác định"


def recv_exact_sync(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Kết nối đóng sớm")
        buf.extend(chunk)
    return bytes(buf)


def fetch_ip_via_socks5_sync(proxy_port: int, host: str = "api.ipify.org") -> str | None:
    raw = None
    try:
        raw = socket.create_connection(("127.0.0.1", proxy_port), timeout=12)
        raw.sendall(b"\x05\x01\x00")
        if recv_exact_sync(raw, 2) != b"\x05\x00":
            return None

        hb = host.encode("ascii")
        raw.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + (443).to_bytes(2, "big"))
        hdr = recv_exact_sync(raw, 4)
        if hdr[0] != 0x05 or hdr[1] != 0x00:
            return None

        if hdr[3] == 0x01:
            recv_exact_sync(raw, 6)
        elif hdr[3] == 0x03:
            dlen = recv_exact_sync(raw, 1)[0]
            recv_exact_sync(raw, dlen + 2)
        elif hdr[3] == 0x04:
            recv_exact_sync(raw, 18)

        ctx = ssl.create_default_context()
        with ctx.wrap_socket(raw, server_hostname=host) as tls_sock:
            tls_sock.sendall(
                f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: P2P-Proxy/1.0\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            chunks = []
            while True:
                data = tls_sock.recv(4096)
                if not data:
                    break
                chunks.append(data)

        body = b"".join(chunks).decode("utf-8", errors="replace").split("\r\n\r\n", 1)[-1].strip()
        return str(ipaddress.ip_address(body))
    except Exception:
        return None
    finally:
        if raw is not None:
            try:
                raw.close()
            except Exception:
                pass


# ==========================================
# 3. ĐỘNG CƠ P2P CLIENT (ASYNCIO CHẠY NỀN)
# ==========================================
class ClientEngine:
    def __init__(self):
        cfg = load_config()
        self.lock = threading.RLock()
        self.state = {
            "status": "STOPPED",  # STOPPED | STARTING | RUNNING | STOPPING
            "secret": cfg["secret"],
            "port": cfg["port"],
            "directIpv4": "Đang kiểm tra...",
            "proxyIpv4": "Chưa bật Proxy",
            "proxyIpv6": "",
            "activeConnections": 0,
            "totalRx": 0,
            "totalTx": 0,
            "logs": [],
        }

        self._endpoint = None
        self._conn = None
        self._conn_lock: asyncio.Lock | None = None
        self._target_addr = None
        self._alpn = b""
        self._local_server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task] = set()
        self._start_task: asyncio.Task | None = None

        self.loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        self._ready.wait()

    def _run_loop(self):
        asyncio.set_event_loop(self.loop)

        async def _init():
            iroh.iroh_ffi.uniffi_set_event_loop(asyncio.get_running_loop())
            self._conn_lock = asyncio.Lock()
            self._ready.set()

        self.loop.run_until_complete(_init())
        self.loop.run_forever()

    def add_log(self, log_type: str, message: str):
        ts = time.strftime("%H:%M:%S")
        with self.lock:
            self.state["logs"].insert(0, {"time": ts, "type": log_type, "message": message})
            if len(self.state["logs"]) > 40:
                self.state["logs"].pop()

    def get_state_copy(self) -> dict:
        with self.lock:
            return {
                "status": self.state["status"],
                "secret": self.state["secret"],
                "port": self.state["port"],
                "directIpv4": self.state["directIpv4"],
                "proxyIpv4": self.state["proxyIpv4"],
                "proxyIpv6": self.state["proxyIpv6"],
                "activeConnections": self.state["activeConnections"],
                "totalRx": self.state["totalRx"],
                "totalTx": self.state["totalTx"],
                "logs": list(self.state["logs"]),
            }

    def refresh_ips_async(self):
        def _worker():
            with self.lock:
                self.state["directIpv4"] = "Đang kiểm tra..."
                is_running = self.state["status"] == "RUNNING"
                port = self.state["port"]
                if is_running:
                    self.state["proxyIpv4"] = "Đang kiểm tra..."

            direct = fetch_direct_ip_sync()
            with self.lock:
                self.state["directIpv4"] = direct

            if is_running:
                v4 = fetch_ip_via_socks5_sync(port, "api.ipify.org")
                v6 = fetch_ip_via_socks5_sync(port, "api6.ipify.org")
                with self.lock:
                    if self.state["status"] == "RUNNING":
                        self.state["proxyIpv4"] = v4 or "Không lấy được IP (kiểm tra Máy 2)"
                        self.state["proxyIpv6"] = v6 if (v6 and v6 != v4) else ""
                if v4:
                    self.add_log("ok", f"IP thoát qua Máy 2: {v4}")
                else:
                    self.add_log("warn", "Không kiểm tra được IP qua Máy 2.")

        threading.Thread(target=_worker, daemon=True).start()

    def start(self, secret: str | None = None, port: int | None = None):
        with self.lock:
            if self.state["status"] != "STOPPED":
                return
            sec = str(secret if secret is not None else self.state["secret"]).strip()
            try:
                prt = int(port if port is not None else self.state["port"])
            except (TypeError, ValueError):
                prt = 0
            if len(sec) < 6 or not (1 <= prt <= 65535):
                self.add_log("warn", "Mật khẩu tối thiểu 6 ký tự và cổng từ 1 đến 65535.")
                return
            self.state["secret"] = sec
            self.state["port"] = prt
            self.state["status"] = "STARTING"
            self.state["proxyIpv4"] = "Đang kết nối Máy 2..."
            self.state["proxyIpv6"] = ""
        save_config(sec, prt)
        asyncio.run_coroutine_threadsafe(self._launch(sec, prt), self.loop)

    def stop(self):
        fut = asyncio.run_coroutine_threadsafe(self._stop_coro(), self.loop)
        try:
            fut.result(timeout=8)
        except Exception:
            pass

    def shutdown(self):
        self.stop()
        self.loop.call_soon_threadsafe(self.loop.stop)

    async def _launch(self, secret: str, port: int):
        task = asyncio.create_task(self._start_coro(secret, port))
        self._start_task = task
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass

    async def _ensure_conn(self):
        async with self._conn_lock:
            if self._conn is not None:
                return self._conn
            self._conn = await asyncio.wait_for(
                self._endpoint.connect(self._target_addr, self._alpn), timeout=20
            )
            return self._conn

    async def _open_stream(self):
        for attempt in range(2):
            conn = await self._ensure_conn()
            try:
                return await conn.open_bi()
            except Exception as exc:
                async with self._conn_lock:
                    if self._conn is conn:
                        self._conn = None
                if attempt == 0:
                    self.add_log("warn", "Đường hầm tạm ngắt, đang tự kết nối lại...")
                else:
                    raise exc

    async def _handle_local_client(
        self, local_reader: asyncio.StreamReader, local_writer: asyncio.StreamWriter
    ):
        send = None
        counted = False
        try:
            bi = await self._open_stream()
            recv = bi.recv()
            send = bi.send()

            with self.lock:
                self.state["activeConnections"] += 1
                counted = True

            async def local_to_iroh():
                try:
                    while True:
                        chunk = await local_reader.read(32768)
                        if not chunk:
                            break
                        await send.write_all(chunk)
                        with self.lock:
                            self.state["totalTx"] += len(chunk)
                except Exception:
                    pass
                finally:
                    try:
                        await send.finish()
                    except Exception:
                        pass

            async def iroh_to_local():
                try:
                    while True:
                        chunk = await recv.read(32768)
                        if not chunk:
                            break
                        local_writer.write(chunk)
                        await local_writer.drain()
                        with self.lock:
                            self.state["totalRx"] += len(chunk)
                except Exception:
                    pass
                finally:
                    try:
                        if local_writer.can_write_eof():
                            local_writer.write_eof()
                    except Exception:
                        pass

            await asyncio.gather(local_to_iroh(), iroh_to_local(), return_exceptions=True)

        except asyncio.CancelledError:
            pass
        except Exception as exc:
            if self.state["status"] == "RUNNING":
                self.add_log("warn", f"Lỗi luồng dữ liệu: {exc}")
        finally:
            if counted:
                with self.lock:
                    self.state["activeConnections"] = max(0, self.state["activeConnections"] - 1)
            try:
                local_writer.close()
                await local_writer.wait_closed()
            except Exception:
                pass
            if send is not None:
                try:
                    await send.finish()
                except Exception:
                    pass

    def _on_local_accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        t = asyncio.create_task(self._handle_local_client(reader, writer))
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    async def _start_coro(self, secret: str, port: int):
        self.add_log("info", "Đang dò tìm và kết nối tới Máy 2 qua mạng P2P...")
        ep = None
        srv = None
        try:
            client_seed, server_id, alpn = derive_credentials(secret)
            self._alpn = alpn
            self._target_addr = make_server_target(server_id)

            ep = await bind_client_endpoint(client_seed)
            self._endpoint = ep
            self._conn = None

            # Xác nhận nối thông thật sự tới Máy 2 trước khi báo RUNNING
            await self._ensure_conn()

            srv = await asyncio.start_server(self._on_local_accept, host="127.0.0.1", port=port)
            self._local_server = srv

            with self.lock:
                self.state["status"] = "RUNNING"
            self.add_log("ok", f"Đã nối thông Máy 2! SOCKS5 mở tại 127.0.0.1:{port}")
            self.refresh_ips_async()

        except BaseException as exc:
            if srv is not None:
                srv.close()
            if self._conn is not None:
                try:
                    self._conn.close(0, b"stop")
                except Exception:
                    pass
            if ep is not None:
                try:
                    await asyncio.wait_for(ep.close(), timeout=3)
                except Exception:
                    pass
            if self._endpoint is ep:
                self._endpoint = None
                self._conn = None
                self._local_server = None
            with self.lock:
                self.state["status"] = "STOPPED"
                self.state["proxyIpv4"] = "Chưa kết nối được"
            if isinstance(exc, asyncio.CancelledError):
                self.add_log("info", "Đã huỷ kết nối đang thiết lập.")
                raise
            self.add_log("warn", f"Không kết nối được Máy 2 (hãy chắc chắn Máy 2 đang bật & khớp SECRET): {exc}")

    async def _stop_coro(self):
        with self.lock:
            if self.state["status"] in ("STOPPED", "STOPPING"):
                return
            self.state["status"] = "STOPPING"
        self.add_log("info", "Đang ngắt toàn bộ kết nối và tắt Proxy...")

        task = self._start_task
        self._start_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

        srv = self._local_server
        self._local_server = None
        if srv is not None:
            srv.close()
            try:
                await asyncio.wait_for(srv.wait_closed(), timeout=2)
            except Exception:
                pass

        for t in list(self._tasks):
            t.cancel()
        self._tasks.clear()

        if self._conn is not None:
            try:
                self._conn.close(0, b"stop")
            except Exception:
                pass
        self._conn = None

        ep = self._endpoint
        self._endpoint = None
        if ep is not None:
            try:
                await asyncio.wait_for(ep.close(), timeout=3)
            except Exception:
                pass

        with self.lock:
            self.state["activeConnections"] = 0
            self.state["status"] = "STOPPED"
            self.state["proxyIpv4"] = "Chưa bật Proxy"
            self.state["proxyIpv6"] = ""
        self.add_log("info", "Proxy đã TẮT hoàn toàn.")


# ==========================================
# 4. GIAO DIỆN LOCAL DASHBOARD (CLIENT APP)
# ==========================================
HTML_UI = """<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Điều Khiển Proxy P2P (Máy 1)</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, sans-serif; }
  body { background: #0f172a; color: #e2e8f0; padding: 18px; min-height: 100vh; }
  .wrap { max-width: 500px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 16px; }
  .header { display: flex; justify-content: space-between; align-items: center; }
  .title { font-size: 18px; font-weight: 700; color: #f8fafc; }
  .badge { padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.3px; }
  .badge-off { background: #334155; color: #cbd5e1; }
  .badge-wait { background: #854d0e; color: #fef08a; }
  .badge-on { background: #14532d; color: #86efac; }
  .btn-main { width: 100%; padding: 14px; border: none; border-radius: 12px; font-size: 16px; font-weight: 700; cursor: pointer; transition: 0.15s; margin-top: 14px; }
  .btn-start { background: #22c55e; color: #052e16; }
  .btn-start:hover { background: #4ade80; }
  .btn-stop { background: #ef4444; color: #fff; }
  .btn-stop:hover { background: #f87171; }
  .btn-main:disabled { opacity: 0.6; cursor: not-allowed; }
  .ip-box { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
  .label { font-size: 11.5px; color: #94a3b8; margin-bottom: 4px; text-transform: uppercase; letter-spacing: 0.5px; }
  .ip-val { font-size: 21px; font-weight: 800; color: #38bdf8; font-family: Consolas, monospace; word-break: break-all; }
  .ip-sub { font-size: 12px; color: #94a3b8; margin-top: 4px; font-family: Consolas, monospace; word-break: break-all; }
  .btn-sm { background: #334155; color: #f1f5f9; border: 1px solid #475569; padding: 8px 12px; border-radius: 8px; cursor: pointer; font-size: 12px; font-weight: 600; white-space: nowrap; }
  .btn-sm:hover { background: #475569; }
  .form-row { display: grid; grid-template-columns: 1fr 100px; gap: 10px; }
  input { width: 100%; background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 9px 10px; font-family: Consolas, monospace; font-size: 13px; }
  input:disabled { opacity: 0.6; }
  .stats { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .stat-item { background: #1e293b; border-radius: 10px; padding: 12px; border: 1px solid #334155; }
  .stat-num { font-size: 20px; font-weight: 700; color: #f8fafc; margin-top: 2px; }
  .shield { background: #0c4a6e; border: 1px solid #0284c7; color: #e0f2fe; padding: 10px 12px; border-radius: 10px; font-size: 12.5px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .log-list { background: #0f172a; border: 1px solid #334155; border-radius: 10px; height: 155px; overflow-y: auto; padding: 10px; font-family: Consolas, monospace; font-size: 12px; }
  .log-row { margin-bottom: 5px; line-height: 1.35; word-break: break-all; }
  .log-time { color: #64748b; margin-right: 6px; }
  .log-ok { color: #86efac; }
  .log-info { color: #93c5fd; }
  .log-warn { color: #fde047; }
  .footer { display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: #64748b; }
  .btn-quit { background: transparent; border: 1px solid #7f1d1d; color: #fca5a5; padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 12px; }
  .btn-quit:hover { background: #7f1d1d; color: #fff; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="header">
      <div class="title">Proxy P2P Client (Máy 1)</div>
      <span id="badge" class="badge badge-off">ĐANG TẮT</span>
    </div>
    <button id="toggleBtn" class="btn-main btn-start" onclick="toggleProxy()">BẬT PROXY NGAY</button>
  </div>

  <div class="card">
    <div class="ip-box">
      <div>
        <div class="label">Địa chỉ IP đang đi ra ngoài (qua Máy 2)</div>
        <div id="proxyIpv4" class="ip-val">Chưa bật Proxy</div>
        <div id="directIpv4" class="ip-sub">IP gốc Máy 1: Đang kiểm tra...</div>
        <div id="proxyIpv6" class="ip-sub"></div>
      </div>
      <button class="btn-sm" onclick="refreshIp()">Cập nhật IP</button>
    </div>
  </div>

  <div class="card">
    <div class="form-row">
      <div>
        <div class="label">Mật khẩu chung (SECRET)</div>
        <input id="secretInput" type="password" placeholder="Khớp với server.py trên Máy 2">
      </div>
      <div>
        <div class="label">Cổng SOCKS5</div>
        <input id="portInput" type="number" min="1" max="65535" value="1080">
      </div>
    </div>
  </div>

  <div class="shield">
    <span>Cài vào trình duyệt (SOCKS5): <b id="socksAddr">127.0.0.1:1080</b></span>
    <button id="copyBtn" class="btn-sm" onclick="copyAddr()">Sao chép</button>
  </div>

  <div class="stats">
    <div class="stat-item">
      <div class="label">Kết nối đang mở</div>
      <div id="conns" class="stat-num">0</div>
    </div>
    <div class="stat-item">
      <div class="label">Dung lượng đã truyền</div>
      <div id="traffic" class="stat-num">0 B</div>
    </div>
  </div>

  <div class="card">
    <div class="label" style="margin-bottom: 8px;">Nhật ký hoạt động trực tiếp</div>
    <div id="logs" class="log-list"></div>
  </div>

  <div class="footer">
    <span>Đóng cửa sổ vẫn giữ trạng thái hiện tại</span>
    <button class="btn-quit" onclick="quitApp()">Thoát hẳn ứng dụng</button>
  </div>
</div>

<script>
  var currentStatus = 'STOPPED';
  var initialized = false;

  function formatBytes(b) {
    if (b < 1024) return b + ' B';
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    if (b < 1073741824) return (b / 1048576).toFixed(2) + ' MB';
    return (b / 1073741824).toFixed(2) + ' GB';
  }

  function escapeHtml(str) {
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function render(data) {
    currentStatus = data.status;
    var badge = document.getElementById('badge');
    var btn = document.getElementById('toggleBtn');
    var secEl = document.getElementById('secretInput');
    var portEl = document.getElementById('portInput');

    if (!initialized) {
      secEl.value = data.secret || '';
      portEl.value = data.port || 1080;
      initialized = true;
    }

    var locked = (data.status !== 'STOPPED');
    secEl.disabled = locked;
    portEl.disabled = locked;

    if (data.status === 'RUNNING') {
      badge.textContent = 'ĐANG BẬT';
      badge.className = 'badge badge-on';
      btn.textContent = 'TẮT PROXY NGAY';
      btn.className = 'btn-main btn-stop';
      btn.disabled = false;
    } else if (data.status === 'STARTING') {
      badge.textContent = 'ĐANG KẾT NỐI...';
      badge.className = 'badge badge-wait';
      btn.textContent = 'Đang tìm & nối tới Máy 2...';
      btn.className = 'btn-main btn-start';
      btn.disabled = true;
    } else if (data.status === 'STOPPING') {
      badge.textContent = 'ĐANG TẮT...';
      badge.className = 'badge badge-wait';
      btn.textContent = 'Đang ngắt kết nối...';
      btn.className = 'btn-main btn-stop';
      btn.disabled = true;
    } else {
      badge.textContent = 'ĐANG TẮT';
      badge.className = 'badge badge-off';
      btn.textContent = 'BẬT PROXY NGAY';
      btn.className = 'btn-main btn-start';
      btn.disabled = false;
    }

    document.getElementById('proxyIpv4').textContent = data.proxyIpv4;
    document.getElementById('directIpv4').textContent = 'IP gốc Máy 1: ' + data.directIpv4;
    document.getElementById('proxyIpv6').textContent = data.proxyIpv6 ? ('IPv6 Máy 2: ' + data.proxyIpv6) : '';
    document.getElementById('socksAddr').textContent = '127.0.0.1:' + (data.port || 1080);
    document.getElementById('conns').textContent = data.activeConnections;
    document.getElementById('traffic').textContent = formatBytes(data.totalRx + data.totalTx);

    var logEl = document.getElementById('logs');
    var html = '';
    for (var i = 0; i < data.logs.length; i++) {
      var item = data.logs[i];
      html += '<div class="log-row"><span class="log-time">[' + escapeHtml(item.time) + ']</span>' +
              '<span class="log-' + escapeHtml(item.type) + '">' + escapeHtml(item.message) + '</span></div>';
    }
    logEl.innerHTML = html || '<div class="log-row" style="color:#64748b">Chưa có hoạt động nào.</div>';
  }

  function poll() {
    fetch('/api/status')
      .then(function(r) { return r.json(); })
      .then(render)
      .catch(function() {
        document.getElementById('badge').textContent = 'ĐÃ THOÁT';
        document.getElementById('badge').className = 'badge badge-off';
        document.getElementById('toggleBtn').disabled = true;
      });
  }

  function toggleProxy() {
    if (currentStatus === 'RUNNING') {
      fetch('/api/stop', { method: 'POST' }).then(poll);
    } else if (currentStatus === 'STOPPED') {
      var payload = {
        secret: document.getElementById('secretInput').value.trim(),
        port: parseInt(document.getElementById('portInput').value, 10) || 1080
      };
      fetch('/api/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      }).then(poll);
    }
  }

  function refreshIp() {
    fetch('/api/refresh-ip', { method: 'POST' }).then(poll);
  }

  function copyAddr() {
    var addr = document.getElementById('socksAddr').textContent;
    navigator.clipboard.writeText(addr);
    var b = document.getElementById('copyBtn');
    b.textContent = 'Đã chép!';
    setTimeout(function() { b.textContent = 'Sao chép'; }, 1500);
  }

  function quitApp() {
    if (!confirm('Tắt hẳn Proxy và đóng chương trình chạy nền?')) return;
    fetch('/api/quit', { method: 'POST' }).then(function() {
      document.body.innerHTML = '<div style="text-align:center;margin-top:80px;color:#94a3b8;font-size:16px;">Đã tắt hoàn toàn ứng dụng. Bạn có thể đóng cửa sổ này.</div>';
      setTimeout(function() { window.close(); }, 600);
    });
  }

  poll();
  setInterval(poll, 1500);
</script>
</body>
</html>"""


def open_app_window(url: str):
    """Tự động mở giao diện dạng cửa sổ ứng dụng bằng Edge có sẵn trên Windows."""
    edge_paths = [
        Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", "")) / "Microsoft/Edge/Application/msedge.exe",
    ]
    for exe in edge_paths:
        if exe.is_file():
            subprocess.Popen([str(exe), f"--app={url}", "--window-size=540,780"])
            return
    webbrowser.open(url)


ALLOWED_ORIGINS = {f"http://127.0.0.1:{UI_PORT}", f"http://localhost:{UI_PORT}"}


def make_handler(engine: ClientEngine, server_ref: list):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass  # Ẩn log HTTP thừa

        def _check_host(self) -> bool:
            host = self.headers.get("Host", "")
            return host in (f"127.0.0.1:{UI_PORT}", f"localhost:{UI_PORT}")

        def _valid_origin(self) -> bool:
            # Chống CSRF: trang web khác không được gọi API điều khiển proxy
            origin = self.headers.get("Origin")
            if origin is not None and origin not in ALLOWED_ORIGINS:
                return False
            site = self.headers.get("Sec-Fetch-Site")
            if site is not None and site not in ("same-origin", "none"):
                return False
            return True

        def _send(self, code: int, content_type: str, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._check_host() or not self._valid_origin():
                return self._send(403, "text/plain", b"Forbidden")
            if self.path == "/":
                return self._send(200, "text/html; charset=utf-8", HTML_UI.encode("utf-8"))
            if self.path == "/api/status":
                data = json.dumps(engine.get_state_copy(), ensure_ascii=False).encode("utf-8")
                return self._send(200, "application/json; charset=utf-8", data)
            self._send(404, "text/plain", b"Not Found")

        def do_POST(self):
            if not self._check_host() or not self._valid_origin():
                return self._send(403, "text/plain", b"Forbidden")

            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) if length > 0 else b""

            if self.path == "/api/start":
                payload = {}
                try:
                    if body:
                        payload = json.loads(body.decode("utf-8"))
                except Exception:
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                engine.start(payload.get("secret"), payload.get("port"))
                return self._send(200, "application/json", b'{"ok":true}')

            if self.path == "/api/stop":
                engine.stop()
                return self._send(200, "application/json", b'{"ok":true}')

            if self.path == "/api/refresh-ip":
                engine.refresh_ips_async()
                return self._send(200, "application/json", b'{"ok":true}')

            if self.path == "/api/quit":
                self._send(200, "application/json", b'{"ok":true}')

                def _shutdown_all():
                    engine.shutdown()
                    if server_ref:
                        server_ref[0].shutdown()

                threading.Thread(target=_shutdown_all, daemon=True).start()
                return

            self._send(404, "text/plain", b"Not Found")

    return Handler


def main():
    url = f"http://127.0.0.1:{UI_PORT}"
    engine = ClientEngine()
    server_ref: list[ThreadingHTTPServer] = []

    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", UI_PORT), make_handler(engine, server_ref))
    except OSError:
        # Nếu ứng dụng đã đang chạy nền thì mở lại đúng cửa sổ giao diện rồi thoát
        open_app_window(url)
        return

    server_ref.append(httpd)
    engine.add_log("info", 'Ứng dụng đã sẵn sàng. Bấm "BẬT PROXY NGAY" để kết nối Máy 2.')
    engine.refresh_ips_async()
    if AUTO_START:
        engine.start()

    threading.Timer(0.4, open_app_window, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        engine.shutdown()
        httpd.server_close()


if __name__ == "__main__":
    main()
