# Proxy SOCKS5 qua mạng P2P (iroh)

Repo: <https://github.com/TranQuy-lab/p2p-socks5-iroh>

Hai máy tự tìm nhau chỉ bằng **một chuỗi `SECRET` chung** — không cần copy/paste ticket, không cần mở cổng hay địa chỉ IP công khai ở Máy 2. Máy 1 mở cổng **SOCKS5 tại `127.0.0.1:1080`**; toàn bộ lưu lượng được đóng gói trong đường hầm mã hóa P2P của [iroh](https://iroh.computer) tới Máy 2, rồi Máy 2 mới mở kết nối ra Internet.

- **Xác thực 2 chiều**: khóa Ed25519 dẫn xuất từ `SECRET` (server kiểm tra đúng client, client chỉ kết nối đúng server).
- **Chặn cứng mạng nội bộ (Anti-LAN / Anti-SSRF)**: `localhost`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10` (CGNAT), `169.254/16`, IPv6 ULA/link-local, multicast… đều bị từ chối trước khi mở socket.
- **Local Dashboard** chạy ở Máy 1 (đóng gói `.exe` tự mở bằng Edge chế độ app).
- Máy 2 chạy ngầm không giao diện, tự khởi động lại khi mất mạng.

## Cấu trúc repo

```
├── server.py            # Máy 2: tunnel P2P + SOCKS5 server + lọc Anti-LAN
├── client.py            # Máy 1: P2P client + SOCKS5 local + Dashboard web
├── requirements.txt     # iroh
├── scripts/
│   ├── 1-Bat-Va-Tu-Khoi-Dong.bat   # bật Máy 2 chạy ngầm + tự chạy cùng Windows
│   └── 2-Tat-Va-Go-Bo.bat          # tắt Máy 2 + gỡ tự khởi động
├── hardened/            # bản gia cố: common.py (Ed25519 tọa độ mở rộng, scrypt), server.py, client_patch.py
├── tests/
│   ├── test_e2e.py      # smoke test end-to-end
│   └── test_hardened.py # RFC 8032, bộ lọc 40 ca IP, IrohBufReader, CSRF hook
└── docs/
    ├── BAO-CAO-LAP-TRINH-MANG.md / .docx   # báo cáo đồ án (6 chương, 5 bảng, 10 hình)
    ├── build_docx.py                       # build lại .docx từ file .md
    └── figs/                               # 10 hình PNG + make_figures.py
```

## Chạy từ mã nguồn

```bash
pip install -r requirements.txt     # duy nhất thư viện iroh

# Máy 2 (đặt SECRET trùng với Máy 1 trong client.py hoặc sửa DEFAULT_SECRET)
python server.py

# Máy 1
python client.py                    # mở Dashboard tại http://127.0.0.1:8787
```

Bấm **BẬT PROXY NGAY** → chờ vài giây, Dashboard hiện IP thoát qua Máy 2.
Sau đó cấu hình trình duyệt dùng SOCKS5 `127.0.0.1:1080` (không cần user/pass).

Đổi `SECRET`: sửa hằng `SECRET` trong `server.py` và `DEFAULT_SECRET` trong `client.py` (hoặc nhập trực tiếp trên Dashboard, giá trị được lưu vào `client_config.json` cạnh file chạy). Hai máy phải giống nhau; tối thiểu 6 ký tự.

## Đóng gói .exe (Windows)

```bat
pip install pyinstaller

pyinstaller --noconsole --onedir --collect-all iroh --name ProxyMay2 server.py
pyinstaller --noconsole --onedir --collect-all iroh --name ProxyMay1 client.py
```

Chép 2 file `.bat` trong `scripts/` vào `dist\ProxyMay2\` rồi nén gửi Máy 2. Bấm `1-Bat-Va-Tu-Khoi-Dong.bat` một lần là Máy 2 chạy ngầm và tự chạy lại mỗi khi mở máy.

## Cơ chế

| Thành phần | Dẫn xuất |
|---|---|
| Seed server (`EndpointOptions.secret_key`) | `SHA256("p2p-proxy-server:" + SECRET)` |
| Seed client | `SHA256("p2p-proxy-client:" + SECRET)` |
| ALPN | `p2p-socks5/` + 16 hex đầu của `SHA256("p2p-proxy-alpn:" + SECRET)` |
| Client phải có | public key của server seed (EndpointId) |
| Server chấp nhận | đúng `remote_id == public key(client seed)` |

- Kết nối là QUIC/TLS 1.3 của iroh; peer được xác thực bằng chính khóa công khai endpoint (không cần chứng chỉ CA).
- Máy 1 dial tới `EndpointId` của Máy 2; iroh tự discovery (DNS/pkarr) + relay (preset `n0`) nên không cần IP công khai ở Máy 2.
- Mỗi kết nối SOCKS5 của trình duyệt = một bidirectional stream (`open_bi`) trên đường hầm.
- Bộ lọc đích: nếu host là IP literal → kiểm tra ngay; nếu là tên miền → `getaddrinfo` toàn bộ bản ghi, mọi IP phải public, sau đó kết nối trực tiếp tới IP đã kiểm tra (tránh DNS rebinding).
- Dashboard HTTP chỉ nghe `127.0.0.1:8787`, kiểm tra `Host`, `Origin`, `Sec-Fetch-Site` để chặn CSRF từ trang web khác.

## Kiểm thử

```bash
python tests/test_e2e.py
```

Test khởi động `server.py`, bật `ClientEngine`, kiểm tra: kết nối bằng đúng SECRET, 7 đích nội bộ bị chặn với mã `0x02`, `example.com:80` trả HTTP 200 qua đường hầm, `/api/status` hoạt động, POST từ Origin lạ bị 403, tắt proxy sạch, SECRET sai không thể kết nối.

```bash
python tests/test_hardened.py     # không cần Internet (cần python-docx? không — chỉ stdlib + iroh)
```

## Báo cáo đồ án và bản gia cố

- Báo cáo: [docs/BAO-CAO-LAP-TRINH-MANG.docx](docs/BAO-CAO-LAP-TRINH-MANG.docx) (nguồn [.md](docs/BAO-CAO-LAP-TRINH-MANG.md), build lại bằng `python3 docs/build_docx.py`; cần `python-docx`; hình sinh bằng `python3 docs/figs/make_figures.py` — cần `matplotlib`, `numpy`).
- Thư mục `hardened/` chứa bản rà soát nâng cấp: Ed25519 tọa độ mở rộng (nhanh ~51,5×), KDF scrypt (~48.900× chi phí dò), bảng chặn IPv4/IPv6 tường minh (bộ test 40/40 so với 37/40), giới hạn thời gian/số luồng, bán đóng TCP đúng cách, CSRF token + giới hạn body cho Dashboard. Xem [hardened/README.md](hardened/README.md) — lưu ý bản gia cố đổi ALPN/KDF nên phải dùng `hardened/common.py` ở **cả hai máy**.

## Hạn chế đã biết

- Chỉ hỗ trợ lệnh SOCKS5 `CONNECT` (TCP), không có `UDP ASSOCIATE` (DNS/UDP đi qua TCP không hỗ trợ theo thiết kế).
- `SECRET` lưu dạng rõ trong mã nguồn/file cấu hình; đây là mô hình chia sẻ khóa đối xứng có chủ đích.
- `SECRET` đổi thì cả 2 máy phải cập nhật cùng lúc (EndpointId thay đổi).
- Kết nối qua relay của mạng n0 (bên thứ ba) khi hai máy không thể hole-punch trực tiếp; lưu lượng vẫn được mã hóa đầu-cuối.
