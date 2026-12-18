"""Máy 2 — server chạy ngầm: mở cổng SOCKS5 cho đúng Máy 1 qua mạng P2P iroh.

- Cặp khóa Ed25519 cố định được dẫn xuất từ SECRET (không cần trao ticket).
- Xác thực 2 chiều: TLS của iroh ràng buộc endpoint ID; server chỉ nhận đúng
  client có cùng SECRET, client chỉ kết nối tới đúng server ID.
- Chặn cứng mọi đích nội bộ (localhost, 10/8, 172.16/12, 192.168/16, CGNAT,
  IPv6 nội bộ, link-local, multicast...) trước khi mở socket ra Internet.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import socket
import sys
import time
from pathlib import Path

import iroh

# ==========================================
# CẤU HÌNH (PHẢI KHỚP VỚI client.py TRÊN MÁY 1)
# ==========================================
SECRET = "MatKhauRiengCuaToi2026!#@"

APP_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent
LOG_FILE = APP_DIR / "server.log"
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def log(msg: str):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:  # --noconsole trên Windows làm sys.stdout = None
        if sys.stdout is not None:
            print(line, flush=True)
    except Exception:
        pass
    try:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


# Làm mới file log mỗi lần khởi động để tránh phình dung lượng
try:
    LOG_FILE.write_text("", encoding="utf-8")
except OSError:
    pass


# ==========================================
# 1. SINH KHÓA CỐ ĐỊNH TỪ SECRET (KHÔNG CẦN TICKET)
# ==========================================
def derive_credentials(secret: str):
    """Dẫn xuất seed server/client + ALPN + public key client (dùng Ed25519 của iroh)."""
    server_seed = hashlib.sha256(f"p2p-proxy-server:{secret}".encode("utf-8")).digest()
    client_seed = hashlib.sha256(f"p2p-proxy-client:{secret}".encode("utf-8")).digest()
    alpn_hash = hashlib.sha256(f"p2p-proxy-alpn:{secret}".encode("utf-8")).hexdigest()[:16]
    alpn = f"p2p-socks5/{alpn_hash}".encode("ascii")
    # iroh.SecretKey.from_bytes(seed).public() trả EndpointId (chính là khóa công khai Ed25519)
    expected_client_pub = iroh.SecretKey.from_bytes(client_seed).public().to_bytes()
    return server_seed, expected_client_pub, alpn


async def bind_endpoint_with_seed(seed_bytes: bytes, alpns: list[bytes]):
    opts = iroh.EndpointOptions(preset=iroh.preset_n0(), alpns=alpns, secret_key=seed_bytes)
    return await iroh.Endpoint.bind(opts)


# ==========================================
# 2. BỘ LỌC CHẶN MẠNG NỘI BỘ (ANTI-LAN / ANTI-SSRF)
# ==========================================
def is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET:
        return False
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


async def resolve_public_target(host: str, port: int) -> str:
    """Trả về IP công cộng đã kiểm tra; mọi IP nội bộ -> PermissionError."""
    try:
        ipaddress.ip_address(host)
        if not is_public_ip(host):
            raise PermissionError("BLOCKED_PRIVATE")
        return host
    except ValueError:
        pass

    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError("ENOTFOUND")

    ips = [info[4][0] for info in infos]
    if any(not is_public_ip(ip) for ip in ips):
        raise PermissionError("BLOCKED_PRIVATE")

    for info in infos:
        if info[0] == socket.AF_INET:
            return info[4][0]
    return ips[0]


# ==========================================
# 3. XỬ LÝ SOCKS5 QUA ĐƯỜNG HẦM P2P
# ==========================================
class IrohBufReader:
    def __init__(self, recv_stream):
        self.recv = recv_stream
        self.buf = bytearray()

    async def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = await self.recv.read(4096)
            if not chunk:
                raise EOFError("Stream đóng sớm")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def drain(self) -> bytes:
        out = bytes(self.buf)
        self.buf.clear()
        return out


async def send_socks_reply(send, rep_code: int):
    try:
        await send.write_all(bytes([0x05, rep_code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
    except Exception:
        pass


async def handle_socks5_stream(bi):
    recv = bi.recv()
    send = bi.send()
    reader = IrohBufReader(recv)
    target_writer = None

    try:
        # Bước 1: Bắt tay SOCKS5 (ver, nmethods, methods)
        head = await asyncio.wait_for(reader.read_exact(2), timeout=10)
        if head[0] != 0x05:
            return
        await asyncio.wait_for(reader.read_exact(head[1]), timeout=10)
        await send.write_all(b"\x05\x00")

        # Bước 2: Đọc yêu cầu CONNECT (ver, cmd, rsv, atyp, dst.addr, dst.port)
        req = await asyncio.wait_for(reader.read_exact(4), timeout=10)
        if req[0] != 0x05:
            return
        if req[1] != 0x01:
            await send_socks_reply(send, 0x07)
            return

        atyp = req[3]
        if atyp == 0x01:
            host = socket.inet_ntoa(await reader.read_exact(4))
        elif atyp == 0x03:
            dlen = (await reader.read_exact(1))[0]
            host = (await reader.read_exact(dlen)).decode("utf-8", errors="strict")
        elif atyp == 0x04:
            host = socket.inet_ntop(socket.AF_INET6, await reader.read_exact(16))
        else:
            await send_socks_reply(send, 0x08)
            return

        port = int.from_bytes(await reader.read_exact(2), "big")
        if not host or port == 0:
            await send_socks_reply(send, 0x04)
            return

        # Bước 3: Lọc Anti-LAN trước khi mở socket ra ngoài
        try:
            safe_ip = await asyncio.wait_for(resolve_public_target(host, port), timeout=10)
        except PermissionError:
            log(f"[CHẶN LAN] {host}:{port}")
            await send_socks_reply(send, 0x02)
            return
        except Exception:
            await send_socks_reply(send, 0x04)
            return

        # Bước 4: Mở kết nối thật ra Internet bằng IP Máy 2
        try:
            target_reader, target_writer = await asyncio.wait_for(
                asyncio.open_connection(safe_ip, port), timeout=15
            )
        except ConnectionRefusedError:
            await send_socks_reply(send, 0x05)
            return
        except Exception:
            await send_socks_reply(send, 0x04)
            return

        await send_socks_reply(send, 0x00)
        extra = reader.drain()
        if extra:
            target_writer.write(extra)
            await target_writer.drain()

        async def iroh_to_tcp():
            try:
                while True:
                    chunk = await recv.read(32768)
                    if not chunk:
                        break
                    target_writer.write(chunk)
                    await target_writer.drain()
            except Exception:
                pass
            finally:
                try:
                    if target_writer.can_write_eof():
                        target_writer.write_eof()
                except Exception:
                    pass

        async def tcp_to_iroh():
            try:
                while True:
                    chunk = await target_reader.read(32768)
                    if not chunk:
                        break
                    await send.write_all(chunk)
            except Exception:
                pass
            finally:
                try:
                    await send.finish()
                except Exception:
                    pass

        await asyncio.gather(iroh_to_tcp(), tcp_to_iroh(), return_exceptions=True)

    except asyncio.CancelledError:
        raise
    except Exception:
        pass
    finally:
        if target_writer is not None:
            try:
                target_writer.close()
                await target_writer.wait_closed()
            except Exception:
                pass
        try:
            await send.finish()
        except Exception:
            pass


async def handle_incoming(incoming, expected_client_pub: bytes, tasks: set):
    conn = None
    try:
        connecting = await incoming.accept()
        conn = await connecting.connect()
        remote_id = conn.remote_id()

        # Tường lửa khóa công khai: chỉ cho phép đúng Máy 1 có cùng SECRET
        if not hmac.compare_digest(remote_id.to_bytes(), expected_client_pub):
            log(f"[TƯỜNG LỬA] Đã chặn thiết bị lạ: {remote_id.fmt_short()}")
            conn.close(1, b"unauthorized")
            return

        log(f"[KẾT NỐI] Máy 1 đã kết nối thành công ({remote_id.fmt_short()})")

        while True:
            bi = await conn.accept_bi()
            t = asyncio.create_task(handle_socks5_stream(bi))
            tasks.add(t)
            t.add_done_callback(tasks.discard)
    except asyncio.CancelledError:
        pass
    except Exception:
        log("[NGẮT KẾT NỐI] Máy 1 đã ngắt kết nối.")
    finally:
        if conn is not None:
            try:
                conn.close(0, b"done")
            except Exception:
                pass


# ==========================================
# 4. VÒNG LẶP TỰ HỒI PHỤC KHI MẤT MẠNG / MỞ MÁY
# ==========================================
async def main():
    iroh.iroh_ffi.uniffi_set_event_loop(asyncio.get_running_loop())
    server_seed, expected_client_pub, alpn = derive_credentials(SECRET)
    tasks: set[asyncio.Task] = set()

    while True:
        ep = None
        try:
            log("Đang khởi tạo đường hầm P2P (Máy 2)...")
            ep = await bind_endpoint_with_seed(server_seed, [alpn])
            try:
                await asyncio.wait_for(ep.online(), timeout=12)
            except Exception:
                pass

            log(f"SẴN SÀNG! Node ID Máy 2: {ep.id().fmt_short()}. Chờ kết nối từ Máy 1...")
            while True:
                incoming = await ep.accept_next()
                if incoming is None:
                    break
                t = asyncio.create_task(handle_incoming(incoming, expected_client_pub, tasks))
                tasks.add(t)
                t.add_done_callback(tasks.discard)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            log(f"Mất mạng hoặc lỗi khởi tạo ({exc}). Tự thử lại sau 10 giây...")
            await asyncio.sleep(10)
        finally:
            for t in list(tasks):
                t.cancel()
            tasks.clear()
            if ep is not None:
                try:
                    await ep.close()
                except Exception:
                    pass


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
