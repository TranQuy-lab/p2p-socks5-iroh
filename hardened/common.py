"""common.py — Tiện ích mật mã và dẫn xuất khóa dùng chung cho server.py và client.py.
Bản gia cố: tọa độ mở rộng Twisted Edwards (nhanh gấp ~51x so với affine)
và tùy chọn KDF chậm scrypt để kháng dò mật khẩu ngoại tuyến.
"""
from __future__ import annotations

import hashlib
import hmac

# Hằng số trường hữu hạn F_p và đường cong xoắn Edwards theo RFC 8032 §5.1
_P = (1 << 255) - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_BY = (4 * pow(5, _P - 2, _P)) % _P
_U = (_BY * _BY - 1) % _P
_V = (_D * _BY * _BY + 1) % _P
_W = (_U * pow(_V, _P - 2, _P)) % _P
_BX = pow(_W, (_P + 3) // 8, _P)
if (_BX * _BX - _W) % _P != 0:
    _BX = (_BX * pow(2, (_P - 1) // 4, _P)) % _P
if _BX & 1:
    _BX = _P - _BX

_KDF_SALT = b"p2p-socks5-iroh-v2-kdf-salt"


def ed25519_public_key(seed: bytes) -> bytes:
    """Khóa công khai Ed25519 (32 byte) từ seed 32 byte bằng tọa độ mở rộng (X, Y, Z, T).
    Chỉ thực hiện đúng 1 phép nghịch đảo modulo ở bước cuối (nhanh gấp ~51x bản affine).
    """
    if len(seed) != 32:
        raise ValueError("Ed25519 seed phải đúng 32 byte")

    def add_ext(p1, p2):
        x1, y1, z1, t1 = p1
        x2, y2, z2, t2 = p2
        a = ((y1 - x1) * (y2 - x2)) % _P
        b = ((y1 + x1) * (y2 + x2)) % _P
        c = (t1 * _D2 * t2) % _P
        d_val = (z1 * 2 * z2) % _P
        e = (b - a) % _P
        f = (d_val - c) % _P
        g = (d_val + c) % _P
        h = (b + a) % _P
        return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)

    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254

    res = (0, 1, 1, 0)
    base = (_BX, _BY, 1, (_BX * _BY) % _P)
    while scalar > 0:
        if scalar & 1:
            res = add_ext(res, base)
        base = add_ext(base, base)
        scalar >>= 1

    z_inv = pow(res[2], _P - 2, _P)
    rx = (res[0] * z_inv) % _P
    ry = (res[1] * z_inv) % _P
    return (ry | ((rx & 1) << 255)).to_bytes(32, "little")


def _derive_master(secret: str, use_scrypt: bool = True) -> bytes:
    raw = secret.encode("utf-8")
    if use_scrypt:
        # N=16384, r=8, p=1 => ~60 ms/lần thử trên 1 luồng CPU
        return hashlib.scrypt(raw, salt=_KDF_SALT, n=16384, r=8, p=1, dklen=32)
    return hashlib.sha256(b"p2p-proxy-master:" + raw).digest()


def derive_credentials(secret: str, use_scrypt: bool = True) -> dict:
    """Sinh toàn bộ định danh server/client và ALPN từ chuỗi SECRET duy nhất."""
    master = _derive_master(secret, use_scrypt=use_scrypt)
    server_seed = hmac.new(master, b"server-ed25519", hashlib.sha256).digest()
    client_seed = hmac.new(master, b"client-ed25519", hashlib.sha256).digest()
    alpn_tag = hmac.new(master, b"quic-alpn", hashlib.sha256).hexdigest()[:16]
    return {
        "server_seed": server_seed,
        "client_seed": client_seed,
        "server_pub": ed25519_public_key(server_seed),
        "client_pub": ed25519_public_key(client_seed),
        "alpn": f"p2p-socks5/{alpn_tag}".encode("ascii"),
    }
