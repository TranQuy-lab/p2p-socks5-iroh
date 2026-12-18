"""server.py — Máy 2 (Headless P2P SOCKS5 Server) — Bản đã rà soát & gia cố."""
from __future__ import annotations

import asyncio
import hmac
import inspect
import ipaddress
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import socket
import sys

import iroh

from common import derive_credentials

SECRET = os.environ.get("P2P_PROXY_SECRET", "ThayBangMatKhauManh>=12KyTu!@#")
MAX_CONCURRENT_STREAMS = 256
SOCKS_HANDSHAKE_TIMEOUT = 10.0
CONNECT_TIMEOUT = 15.0
IDLE_TIMEOUT = 180.0
USE_SCRYPT = True
HANDSHAKE = b"\x05\x00"

APP_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent
LOG_FILE = APP_DIR / "server.log"

logger = logging.getLogger("p2p-server")
logger.setLevel(logging.INFO)
_handler = RotatingFileHandler(LOG_FILE, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
_handler.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s %(message)s"))
logger.addHandler(_handler)

# Dải địa chỉ đặc biệt bị chặn cứng (phòng thủ độc lập phiên bản Python)
BLOCKED_V4 = (
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT (RFC 6598)
    ipaddress.ip_network("192.0.0.0/24"),     # IETF Protocol Assignments (gồm PCP 192.0.0.9)
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1 (RFC 5737)
    ipaddress.ip_network("192.88.99.0/24"),   # 6to4 Relay cũ (RFC 7526)
    ipaddress.ip_network("198.18.0.0/15"),    # Benchmarking (RFC 2544)
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2 (RFC 5737)
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3 (RFC 5737)
    ipaddress.ip_network("240.0.0.0/4"),      # Reserved (RFC 1112)
)
BLOCKED_V6 = (
    ipaddress.ip_network("::/96"),            # IPv4-compatible cũ
    ipaddress.ip_network("::ffff:0:0:0/96"),  # SIIT IPv4-translated (RFC 2765)
    ipaddress.ip_network("64:ff9b::/96"),     # NAT64 Well-Known (RFC 6052)
    ipaddress.ip_network("64:ff9b:1::/48"),   # NAT64 Local-Use (RFC 8215)
    ipaddress.ip_network("100::/64"),         # Discard-Only (RFC 6666)
    ipaddress.ip_network("2001::/32"),        # Teredo (RFC 4380)
    ipaddress.ip_network("2001:db8::/32"),    # Documentation (RFC 3849)
    ipaddress.ip_network("2002::/16"),        # 6to4 (RFC 3056)
    ipaddress.ip_network("fc00::/7"),         # ULA (RFC 4193)
    ipaddress.ip_network("fec0::/10"),        # Site-local cũ (RFC 3879)
)


def is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            else:
                if ip.is_site_local or any(ip in net for net in BLOCKED_V6):
                    return False
                return (
                    ip.is_global and not ip.is_private and not ip.is_loopback
                    and not ip.is_link_local and not ip.is_multicast
                    and not ip.is_reserved and not ip.is_unspecified
                )
        if isinstance(ip, ipaddress.IPv4Address):
            if any(ip in net for net in BLOCKED_V4):
                return False
        return (
            ip.is_global and not ip.is_private and not ip.is_loopback
            and not ip.is_link_local and not ip.is_multicast
            and not ip.is_reserved and not ip.is_unspecified
        )
    except ValueError:
        return False


async def resolve_public_target(host: str, port: int) -> str:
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


async def maybe_await(val):
    return await val if inspect.isawaitable(val) else val


def is_allowed_remote(remote_id_obj, expected_pub_bytes: bytes) -> bool:
    if hasattr(remote_id_obj, "to_bytes"):
        try:
            return hmac.compare_digest(bytes(remote_id_obj.to_bytes()), expected_pub_bytes)
        except Exception:
            pass
    return hmac.compare_digest(str(remote_id_obj).strip().lower(), expected_pub_bytes.hex().lower())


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


async def _relay_bidirectional(recv, send, target_reader, target_writer):
    """Chuyển tiếp song công giữ TCP Half-Close; hủy chiều kia nếu có ngoại lệ."""
    async def iroh_to_tcp():
        while True:
            chunk = await asyncio.wait_for(recv.read(32768), timeout=IDLE_TIMEOUT)
            if not chunk:
                break
            target_writer.write(chunk)
            await target_writer.drain()
        if target_writer.can_write_eof():
            target_writer.write_eof()

    async def tcp_to_iroh():
        while True:
            chunk = await asyncio.wait_for(target_reader.read(32768), timeout=IDLE_TIMEOUT)
            if not chunk:
                break
            await send.write_all(chunk)
        await maybe_await(send.finish())

    t1 = asyncio.create_task(iroh_to_tcp())
    t2 = asyncio.create_task(tcp_to_iroh())
    done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    had_error = any(t.exception() is not None for t in done if not t.cancelled())
    if had_error:
        for p in pending:
            p.cancel()
    await asyncio.gather(*pending, return_exceptions=True)


async def handle_socks5_stream(bi, sem: asyncio.Semaphore):
    async with sem:
        recv = bi.recv()
        send = bi.send()
        reader = IrohBufReader(recv)
        target_writer = None
        try:
            async def _negotiate():
                head = await reader.read_exact(2)
                if head[0] != 0x05:
                    return None
                methods = await reader.read_exact(head[1])
                if 0x00 not in methods:
                    await send.write_all(b"\x05\xff")
                    return None
                await send.write_all(HANDSHAKE)

                req = await reader.read_exact(4)
                if req[0] != 0x05:
                    return None
                if req[1] != 0x01:
                    await send_socks_reply(send, 0x07)
                    return None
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
                    return None
                port = int.from_bytes(await reader.read_exact(2), "big")
                return host, port

            parsed = await asyncio.wait_for(_negotiate(), timeout=SOCKS_HANDSHAKE_TIMEOUT)
            if not parsed:
                return
            host, port = parsed
            if not host or port == 0:
                await send_socks_reply(send, 0x04)
                return

            try:
                safe_ip = await asyncio.wait_for(resolve_public_target(host, port), timeout=10.0)
            except PermissionError:
                logger.warning("[CHẶN LAN] %s:%s", host, port)
                await send_socks_reply(send, 0x02)
                return
            except Exception:
                await send_socks_reply(send, 0x04)
                return

            try:
                target_reader, target_writer = await asyncio.wait_for(
                    asyncio.open_connection(safe_ip, port), timeout=CONNECT_TIMEOUT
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

            await _relay_bidirectional(recv, send, target_reader, target_writer)
        except (asyncio.CancelledError, EOFError, TimeoutError, Exception):
            pass
        finally:
            if target_writer is not None:
                try:
                    target_writer.close()
                    await target_writer.wait_closed()
                except Exception:
                    pass
            try:
                await maybe_await(send.finish())
            except Exception:
                pass


async def bind_endpoint_with_seed(seed_bytes: bytes, alpns: list[bytes]):
    preset = iroh.preset_n0()
    candidates = [seed_bytes]
    if hasattr(iroh, "SecretKey"):
        try:
            candidates.insert(0, iroh.SecretKey.from_bytes(seed_bytes))
        except Exception:
            pass
    last_err = None
    for sk in candidates:
        try:
            opts = iroh.EndpointOptions(preset=preset, alpns=alpns, secret_key=sk)
            return await iroh.Endpoint.bind(opts)
        except TypeError as err:
            last_err = err
    raise RuntimeError(f"Phiên bản iroh hiện tại không hỗ trợ secret_key cố định: {last_err}")


async def handle_incoming(incoming, expected_client_pub: bytes, tasks: set, sem: asyncio.Semaphore):
    conn = None
    try:
        connecting = await maybe_await(incoming.accept())
        conn = await maybe_await(connecting.connect())
        remote_id = await maybe_await(conn.remote_id())
        if not is_allowed_remote(remote_id, expected_client_pub):
            logger.warning("[TƯỜNG LỬA] Chặn thiết bị lạ: %s...", str(remote_id)[:16])
            if hasattr(conn, "close"):
                await maybe_await(conn.close(1, b"unauthorized"))
            return
        logger.info("[KẾT NỐI] Máy 1 hợp lệ (%s...)", str(remote_id)[:12])
        while True:
            bi = await conn.accept_bi()
            t = asyncio.create_task(handle_socks5_stream(bi, sem))
            tasks.add(t)
            t.add_done_callback(tasks.discard)
    except asyncio.CancelledError:
        pass
    except Exception as exc:
        logger.info("[NGẮT KẾT NỐI] %s", exc)
    finally:
        if conn is not None and hasattr(conn, "close"):
            try:
                await maybe_await(conn.close(0, b"done"))
            except Exception:
                pass


async def main():
    iroh.iroh_ffi.uniffi_set_event_loop(asyncio.get_running_loop())
    creds = derive_credentials(SECRET, use_scrypt=USE_SCRYPT)
    sem = asyncio.Semaphore(MAX_CONCURRENT_STREAMS)
    tasks: set[asyncio.Task] = set()

    while True:
        ep = None
        try:
            logger.info("Đang khởi tạo đường hầm P2P (Máy 2)...")
            ep = await bind_endpoint_with_seed(creds["server_seed"], [creds["alpn"]])
            if hasattr(ep, "online"):
                try:
                    await asyncio.wait_for(maybe_await(ep.online()), timeout=12)
                    logger.info("SẴN SÀNG! Máy 2 đã đăng ký mạng P2P và đang chờ Máy 1.")
                except Exception as exc:
                    logger.warning("ep.online() chưa xác nhận (%s) — tiếp tục chờ.", exc)
            while True:
                incoming = await ep.accept_next()
                if incoming is None:
                    break
                t = asyncio.create_task(handle_incoming(incoming, creds["client_pub"], tasks, sem))
                tasks.add(t)
                t.add_done_callback(tasks.discard)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error("Mất mạng hoặc lỗi khởi tạo (%s). Thử lại sau 10 giây...", exc)
            await asyncio.sleep(10)
        finally:
            for t in list(tasks):
                t.cancel()
            tasks.clear()
            if ep is not None:
                try:
                    await maybe_await(ep.close())
                except Exception:
                    pass


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
