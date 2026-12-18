"""test_hardened.py — Kiểm thử bản gia cố: Ed25519, dẫn xuất khóa, lọc IP, IrohBufReader."""
from __future__ import annotations

import asyncio
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "hardened"))

import common  # noqa: E402
import server as srv  # noqa: E402

# 1. RFC 8032 §7.1 test vectors (seed -> public key)
VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
]


def test_rfc8032():
    for seed_hex, exp_hex in VECTORS:
        got = common.ed25519_public_key(bytes.fromhex(seed_hex)).hex()
        assert got == exp_hex, (seed_hex[:8], got)


def test_derive_domain_separation():
    a = common.derive_credentials("MatKhauRiengCuaToi2026!#@", use_scrypt=False)
    b = common.derive_credentials("MatKhauRiengCuaToi2026!#A", use_scrypt=False)
    assert a["server_seed"] != a["client_seed"]
    assert a["server_pub"] != a["client_pub"]
    assert a["server_pub"] != b["server_pub"]
    assert a["client_pub"] != b["client_pub"]
    assert a["alpn"] != b["alpn"]
    # Cùng SECRET + scrypt cho kết quả tất định
    c = common.derive_credentials("MatKhauRiengCuaToi2026!#@", use_scrypt=True)
    d = common.derive_credentials("MatKhauRiengCuaToi2026!#@", use_scrypt=True)
    assert c == d and c["alpn"].startswith(b"p2p-socks5/")
    # 1 ký tự khác -> avalanche ~50% trên server_pub
    bits = sum(bin(x ^ y).count("1") for x, y in zip(a["server_pub"], b["server_pub"]))
    assert 80 <= bits <= 180, bits


IPS = [
    ("127.0.0.1", False), ("127.255.255.254", False), ("10.0.0.1", False), ("172.16.0.1", False),
    ("172.31.255.255", False), ("172.32.0.1", True), ("192.168.1.1", False), ("100.64.0.1", False),
    ("100.127.255.255", False), ("100.128.0.1", True), ("169.254.169.254", False), ("0.0.0.0", False),
    ("224.0.0.1", False), ("192.0.0.9", False), ("192.88.99.1", False), ("198.18.0.1", False),
    ("203.0.113.10", False), ("255.255.255.255", False), ("8.8.8.8", True), ("1.1.1.1", True),
    ("142.250.199.46", True), ("::1", False), ("::", False), ("::192.168.1.1", False),
    ("::ffff:192.168.1.1", False), ("::ffff:127.0.0.1", False), ("::ffff:100.64.0.1", False),
    ("::ffff:0:192.168.1.1", False), ("::ffff:8.8.8.8", True), ("fe80::1", False),
    ("fec0::1", False), ("fc00::1", False), ("fd12:3456:789a::1", False), ("ff02::1", False),
    ("64:ff9b::192.168.1.1", False), ("64:ff9b:1::10.0.0.1", False), ("2002:c0a8:0101::1", False),
    ("2001:0000:4136:e378:8000:63bf:3fff:fdd2", False), ("2001:4860:4860::8888", True),
    ("not-an-ip", False),
]


def test_ip_filter_40_cases():
    for ip_s, expected in IPS:
        got = srv.is_public_ip(ip_s)
        assert got == expected, (ip_s, expected, got)


def test_remote_id_check():
    pub = hashlib.sha256(b"x").digest()

    class IdBytes:
        def to_bytes(self):
            return pub

    assert srv.is_allowed_remote(IdBytes(), pub) is True
    assert srv.is_allowed_remote(pub.hex(), pub) is True
    assert srv.is_allowed_remote("00" * 32, pub) is False


class _ChunkRecv:
    def __init__(self, chunks):
        self.chunks = list(chunks)

    async def read(self, n):
        return self.chunks.pop(0) if self.chunks else b""


async def _bufreader_checks():
    # Phân mảnh 1 byte toàn bộ Greeting + CONNECT IPv4 8.8.8.8:443
    pkt = b"\x05\x01\x00" + b"\x05\x01\x00\x01" + bytes([8, 8, 8, 8]) + (443).to_bytes(2, "big")
    r = srv.IrohBufReader(_ChunkRecv([bytes([b]) for b in pkt]))
    assert await r.read_exact(2) == b"\x05\x01"
    assert await r.read_exact(1) == b"\x00"
    assert await r.read_exact(4) == b"\x05\x01\x00\x01"
    assert await r.read_exact(4) == bytes([8, 8, 8, 8])
    assert int.from_bytes(await r.read_exact(2), "big") == 443

    # Pipelining: TLS/HTTP gửi kèm ngay sau header SOCKS5 -> drain() giữ trọn 37 byte
    extra = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    assert len(extra) == 37
    r2 = srv.IrohBufReader(_ChunkRecv([pkt + extra]))
    for n in (2, 1, 4, 4, 2):
        await r2.read_exact(n)
    assert r2.drain() == extra


def test_bufreader():
    asyncio.run(_bufreader_checks())


def test_csrf_hook_and_handler():
    patch = __import__("client_patch")
    html = patch.apply_csrf_hook("<html><head></head><body><script>fetch('/api/status')</script></body></html>")
    assert 'name="csrf-token"' in html and "X-CSRF-Token" in html and "__CSRF_TOKEN__" in html


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS", name)
    print(f"ALL PASS ({len(IPS)} IP cases)")
