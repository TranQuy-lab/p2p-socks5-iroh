"""Smoke test end-to-end: server.py + ClientEngine + SOCKS5 + Local Dashboard.

Chạy: python tests/test_e2e.py  (trong venv đã cài iroh)
Yêu cầu: máy có Internet (iroh discovery/relay), port 8787 & 1091-1092 rảnh.
"""

import json
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import client as client_mod  # noqa: E402

SECRET = client_mod.DEFAULT_SECRET
SOCKS_PORT = 1091


def wait_until(pred, timeout, step=0.3, label=""):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(step)
    raise AssertionError(f"timeout waiting for {label}")


def socks_connect(target_host, target_port, port=SOCKS_PORT):
    s = socket.create_connection(("127.0.0.1", port), timeout=20)
    s.settimeout(20)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    hb = target_host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + target_port.to_bytes(2, "big"))
    hdr = s.recv(4)
    assert len(hdr) == 4 and hdr[0] == 0x05, hdr
    rep = hdr[1]
    if hdr[3] == 0x01:
        s.recv(6)
    elif hdr[3] == 0x04:
        s.recv(18)
    elif hdr[3] == 0x03:
        n = s.recv(1)[0]
        s.recv(n + 2)
    return s, rep


def main():
    t0 = time.time()

    def mark(msg):
        print(f"[OK] {msg} ({time.time() - t0:.1f}s)")

    (ROOT / "server.log").unlink(missing_ok=True)
    server_proc = subprocess.Popen(
        [sys.executable, str(ROOT / "server.py")],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    engine = None
    httpd = None
    try:
        # 1. Server sẵn sàng
        wait_until(
            lambda: (ROOT / "server.log").exists()
            and "SẴN SÀNG" in (ROOT / "server.log").read_text(encoding="utf-8", errors="replace"),
            40,
            label="server sẵn sàng",
        )
        mark("server.py đã lên và sẵn sàng")

        # 2. Client engine kết nối bằng đúng SECRET
        engine = client_mod.ClientEngine()
        engine.start(SECRET, SOCKS_PORT)
        wait_until(lambda: engine.get_state_copy()["status"] == "RUNNING", 40, label="client RUNNING")
        mark("client kết nối được Máy 2 -> RUNNING")

        # 3. Anti-LAN: mọi đích nội bộ phải bị chặn (rep = 0x02)
        for host, port in [
            ("127.0.0.1", 80),
            ("localhost", 80),
            ("10.0.0.1", 80),
            ("192.168.1.1", 80),
            ("172.16.0.1", 80),
            ("100.64.0.1", 80),
            ("169.254.169.254", 80),
        ]:
            s, rep = socks_connect(host, port)
            s.close()
            assert rep == 0x02, f"{host}:{port} rep={rep}"
        mark("Anti-LAN chặn đủ 7 đích nội bộ")

        # 4. Đi ra Internet thật qua Máy 2
        s, rep = socks_connect("example.com", 80)
        assert rep == 0, f"connect example.com rep={rep}"
        s.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
        s.close()
        assert b"200" in data.split(b"\r\n", 1)[0], data[:80]
        mark("SOCKS5 ra Internet thành công (example.com HTTP 200)")

        # 5. UI HTTP + CSRF
        httpd = client_mod.ThreadingHTTPServer(
            ("127.0.0.1", client_mod.UI_PORT), client_mod.make_handler(engine, [])
        )
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{client_mod.UI_PORT}"

        with urllib.request.urlopen(base + "/api/status", timeout=5) as r:
            st = json.loads(r.read().decode("utf-8"))
        assert st["status"] == "RUNNING"
        assert "logs" in st and st["port"] == SOCKS_PORT

        evil = urllib.request.Request(
            base + "/api/stop", data=b"{}", method="POST", headers={"Origin": "https://evil.example"}
        )
        try:
            urllib.request.urlopen(evil, timeout=5)
            raise AssertionError("CSRF phải bị chặn 403")
        except urllib.error.HTTPError as e:
            assert e.code == 403, e.code
        mark("Dashboard /api/status hoạt động, POST Origin lạ bị 403")

        # 6. Tắt proxy
        engine.stop()
        wait_until(lambda: engine.get_state_copy()["status"] == "STOPPED", 15, label="client STOPPED")
        mark("Tắt proxy -> STOPPED")

        # 7. Sai SECRET: không được RUNNING
        engine.start("sai-mat-khau-999", SOCKS_PORT + 1)
        wait_until(lambda: engine.get_state_copy()["status"] == "STOPPED", 35, label="sai secret bị từ chối")
        assert any("Không kết nối được" in lg["message"] for lg in engine.get_state_copy()["logs"])
        mark("Sai SECRET bị từ chối, quay về STOPPED")

        print("ALL TESTS PASSED")
    finally:
        try:
            if httpd is not None:
                httpd.shutdown()
                httpd.server_close()
        except Exception:
            pass
        try:
            if engine is not None:
                engine.shutdown()
        except Exception:
            pass
        try:
            server_proc.terminate()
            server_proc.wait(timeout=5)
        except Exception:
            server_proc.kill()


if __name__ == "__main__":
    main()
