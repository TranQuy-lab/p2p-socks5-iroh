# Bản gia cố (`hardened/`)

Các mô-đun đã rà soát, sửa lỗi bàn giao kèm báo cáo. Bản chạy chính vẫn là
`server.py` / `client.py` ở thư mục gốc; thư mục này chứa phiên bản tăng cường
có thể thay thế theo hướng dẫn dưới đây.

| Tệp | Vai trò |
|---|---|
| `common.py` | `ed25519_public_key()` (tọa độ mở rộng, nhanh hơn ~51×) và `derive_credentials(secret, use_scrypt=True)` dùng chung cho cả 2 phía |
| `server.py` | Máy 2: bảng chặn IPv4/IPv6 tường minh, giới hạn bắt tay/số luồng, bán đóng TCP đúng cách, log xoay vòng 2 MB |
| `client_patch.py` | Vá Dashboard: CSRF token, kiểm tra Origin, giới hạn body 16 KB, `main_safe()` bind trước khi tạo engine |

## Tích hợp

1. **Bắt buộc cả hai phía dùng chung `common.derive_credentials`** (vì bản gia cố
   đổi công thức ALPN và dùng scrypt cho master key):

   ```python
   # trong client.py
   from common import derive_credentials  # thay cho hàm nội sinh + dẫn xuất ALPN
   creds = derive_credentials(secret, use_scrypt=True)
   client_seed = creds["client_seed"]
   server_pub  = creds["server_pub"]
   alpn        = creds["alpn"]
   ```

2. Sao chép `common.py` cạnh `server.py` (bản gia cố) và cạnh `client.py`.
3. Với Dashboard: đặt `HTML_UI = apply_csrf_hook(HTML_UI)` rồi dùng
   `make_hardened_handler(...)` và `main_safe(...)` thay cho handler/`main()` cũ.
4. Kiểm tra: `.venv/bin/python tests/test_hardened.py` → `ALL PASS (40 IP cases)`.

## Kết quả kiểm thử

- RFC 8032 §7.1 (3 vector) – khớp.
- Bộ lọc IP: **40/40** (bản gốc 37/40; sót `192.0.0.9`, `192.88.99.1`, `fec0::1`).
- `IrohBufReader`: phân mảnh 1 byte và pipelining giữ nguyên byte dư – đạt.
- Ed25519: affine trung bình 150,491 ms → tọa độ mở rộng 2,924 ms (≈51,5×).
- KDF: SHA-256 (1,24 µs) → scrypt (60,64 ms) — chậm hơn ≈48.900×.
