# BÁO CÁO ĐỒ ÁN MÔN HỌC: LẬP TRÌNH MẠNG

## Đề tài: Xây dựng ứng dụng proxy SOCKS5 qua mạng ngang hàng P2P (iroh) với xác thực hai chiều và chặn truy cập mạng nội bộ

Sinh viên thực hiện: [Họ và tên] – MSSV: [MSSV]  
Lớp: [Lớp] – Giảng viên hướng dẫn: [Họ và tên]  
Học kỳ: [Học kỳ] – Năm học 2025–2026

---

## Tóm tắt

Đồ án xây dựng một ứng dụng proxy cá nhân kiểu peer-to-peer gồm hai chương trình Python độc lập: **Máy 1 (client)** chạy giao diện điều khiển nội bộ, mở cổng SOCKS5 tại địa chỉ `127.0.0.1:1080`; **Máy 2 (server)** chạy nền không giao diện, đóng vai trò cổng ra Internet. Hai máy chỉ cần dùng chung một chuỗi `SECRET`: từ chuỗi này, mỗi bên tự dẫn xuất khóa Ed25519, mã ALPN và địa chỉ endpoint trên mạng P2P của thư viện `iroh`, nên không cần trao đổi ticket hay cấu hình địa chỉ IP. Mỗi kết nối TCP từ trình duyệt được ánh xạ thành một luồng hai chiều (bidirectional stream) qua đường hầm mã hóa QUIC/TLS 1.3. Server xác thực khóa công khai của client và chặn cứng mọi đích thuộc dải mạng nội bộ (loopback, RFC 1918, CGNAT, link-local, metadata dịch vụ đám mây…) nhằm biến đường hầm thành cổng ra Internet thuần túy. Kết quả kiểm thử end-to-end trên Python 3.12.3 và `iroh` 1.2.0 cho thấy máy chủ sẵn sàng sau khoảng 3,3 giây, client kết nối xong sau khoảng 0,6 giây kể từ lúc bắt đầu dò, cả 7 đích nội bộ bị từ chối đúng mã SOCKS5 `0x02`, truy cập `example.com:80` trả HTTP 200 qua đường hầm, và client dùng sai `SECRET` bị từ chối về trạng thái dừng.

---

## Chương 1. Giới thiệu

### 1.1 Bối cảnh

Trong mạng hiện đại, phần lớn người dùng nằm sau NAT của nhà cung cấp dịch vụ, không thể mở cổng ra Internet. Các giải pháp proxy truyền thống đòi hỏi máy chủ có địa chỉ IP công khai và cấu hình tường lửa, hoặc phải trao đổi một vé kết nối (ticket/token) dài và dễ hết hạn. Mạng ngang hàng hiện đại (peer-to-peer) giải quyết được vấn đề địa chỉ nhờ các cơ chế tìm đường tự động (discovery) và chuyển tiếp (relay), đồng thời xác thực danh tính bằng khóa công khai thay vì chứng chỉ do tổ chức cấp.

### 1.2 Mục tiêu

1. Hai máy tự tìm thấy nhau chỉ bằng một chuỗi `SECRET` chung, không cần chép tay mã ticket.
2. Xác thực hai chiều: server chỉ nhận đúng client có cùng `SECRET`; client chỉ kết nối tới đúng server có cùng `SECRET`.
3. Mở cổng SOCKS5 cục bộ trên Máy 1 để trình duyệt sử dụng trực tiếp.
4. Chặn tuyệt đối mọi yêu cầu tới địa chỉ mạng nội bộ ở phía server (chống SSRF và chặn truy cập LAN của Máy 2).
5. Giao diện điều khiển trực quan (bật/tắt, xem IP thoát, nhật ký, thống kê) chạy trên Máy 1; Máy 2 chạy ngầm và tự hồi phục khi mất mạng.
6. Đóng gói thành tệp thực thi để sử dụng không cần cài Python trên máy đích.

### 1.3 Phạm vi

- Hỗ trợ lệnh SOCKS5 `CONNECT` trên TCP (HTTP, HTTPS qua TLS, SSH…). Không hỗ trợ `BIND` và `UDP ASSOCIATE`.
- Mục tiêu chạy trên Windows (đóng gói `.exe`), mã nguồn chạy được trên Windows và Linux.
- Không sử dụng cơ sở dữ liệu hay cấu hình máy chủ tập trung; cấu hình nằm trong biến `SECRET` của mã nguồn và tệp `client_config.json` cạnh chương trình.

---

## Chương 2. Cơ sở lý thuyết

### 2.1 Giao thức SOCKS5 (RFC 1928)

SOCKS5 hoạt động qua ba bước:

1. **Chào hỏi**: client gửi `VER (0x05)`, `NMETHODS`, danh sách phương thức xác thực. Server chọn một phương thức; trong đồ án là `0x00` (không cần xác thực), vì bản thân đường hầm P2P đã xác thực.
2. **Yêu cầu**: client gửi `VER`, `CMD`, `RSV`, `ATYP`, `DST.ADDR`, `DST.PORT`. Với `CMD = 0x01` (CONNECT) và `ATYP`:
   - `0x01`: IPv4 4 byte;
   - `0x03`: tên miền, 1 byte độ dài + chuỗi;
   - `0x04`: IPv6 16 byte.
3. **Hồi đáp**: server trả `VER`, `REP`, `RSV`, `ATYP`, `BND.ADDR`, `BND.PORT`. Các mã `REP` được dùng trong đồ án: `0x00` thành công, `0x02` bị chặn bởi bộ quy tắc (chính là kết quả của bộ lọc chống mạng nội bộ), `0x04` không tìm thấy đích, `0x05` kết nối bị từ chối.

Sau bước 3, hai phía chuyển sang chế độ truyền dữ liệu thô hai chiều cho tới khi đóng kết nối.

### 2.2 Mạng ngang hàng với thư viện iroh

`iroh` là thư viện mạng P2P viết bằng Rust, cung cấp:

- **Endpoint và EndpointId**: mỗi endpoint có một cặp khóa Ed25519; `EndpointId` chính là khóa công khai 32 byte. Danh tính peer được xác thực ngay trong bắt tay TLS 1.3 của QUIC, nên không cần CA.
- **ALPN**: nhãn giao thức ứng dụng trong TLS; hai bên chỉ nói chuyện được khi ALPN khớp.
- **Discovery và relay**: khi chỉ biết `EndpointId`, iroh tự tìm địa chỉ qua hệ thống DNS/pkarr và dùng relay của preset `n0` để chuyển tiếp khi hai máy không thể đục lỗ NAT trực tiếp. Toàn bộ dữ liệu trên đường hầm vẫn được mã hóa đầu cuối.
- **Stream hai chiều**: sau khi kết nối, mỗi bên có thể mở nhiều luồng (`open_bi`/`accept_bi`), mỗi luồng có hai chiều đọc/ghi độc lập. Đây là đơn vị ánh xạ 1–1 với một kết nối SOCKS5.

### 2.3 Xác thực dựa trên khóa Ed25519 dẫn xuất từ SECRET

Ed25519 là chữ ký số trên đường cong twisted Edwards, khóa riêng 32 byte sinh ra khóa công khai 32 byte. Thay vì nhập ticket, đồ án dùng hàm băm SHA-256 theo miền tách biệt (domain separation) để sinh khóa:

- `server_seed = SHA-256("p2p-proxy-server:" + SECRET)`
- `client_seed = SHA-256("p2p-proxy-client:" + SECRET)`
- `alpn = "p2p-socks5/" + hex(SHA-256("p2p-proxy-alpn:" + SECRET))[:16]`

Nhờ tách miền, khóa server và client độc lập nhau; nhờ hàm một chiều, chỉ ai biết `SECRET` mới tính được khóa riêng tương ứng với `EndpointId` đã định trước. Hai bên khớp nhau mà không cần trao đổi gì.

### 2.4 Chống SSRF và chặn mạng nội bộ

Khi server nhận yêu cầu kết nối tới một đích, đích hợp lệ phải là **địa chỉ công cộng toàn cục**. Bộ lọc dùng module `ipaddress` và các điều kiện:

- IPv4 đặc biệt: `0.0.0.0/8` (không xác định), `127.0.0.0/8` (loopback), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918), `169.254.0.0/16` (link-local, gồm cả địa chỉ metadata dịch vụ đám mây `169.254.169.254`), `100.64.0.0/10` (CGNAT theo RFC 6598), `224.0.0.0/4` (multicast), `240.0.0.0/4` (reserved).
- IPv6: ULA `fc00::/7`, link-local `fe80::/10`, loopback `::1`, multicast `ff00::/8`, địa chỉ ánh xạ IPv4 `::ffff:a.b.c.d` được chuyển về dạng IPv4 để kiểm tra.
- Với tên miền: phân giải toàn bộ bản ghi A/AAAA; **tất cả** địa chỉ nhận được phải là công cộng, nếu chỉ một bản ghi trỏ về mạng nội bộ thì cả yêu cầu bị từ chối. Server kết nối trực tiếp tới địa chỉ IP đã kiểm tra (không phân giải lại), loại bỏ nguy cơ DNS rebinding đổi kết quả giữa lúc kiểm tra và lúc kết nối.

---

## Chương 3. Thiết kế hệ thống

### 3.1 Kiến trúc tổng thể

```
┌──────────────────────────── Máy 1 (client.py) ────────────────────────────┐
│  Trình duyệt ──SOCKS5(127.0.0.1:1080)──► SOCKS5 local server             │
│                                             │ mỗi kết nối = 1 luồng QUIC   │
│  Dashboard (http://127.0.0.1:8787) ──► ClientEngine (asyncio)             │
│                                             │                              │
│  Endpoint iroh: client_seed = SHA256("p2p-proxy-client:" + SECRET)        │
└─────────────────────────────────────────────┼──────────────────────────────┘
                                              │ QUIC/TLS 1.3, ALPN của SECRET
                                              │ discovery (+ relay n0 nếu cần)
┌─────────────────────────────────────────────▼──────────────────────────────┐
│ Endpoint iroh: server_seed = SHA256("p2p-proxy-server:" + SECRET)          │
│  Kiểm tra remote_id == public key(client_seed)? ── không ──► đóng          │
│  Mỗi luồng nhận từ Máy 1 ──► đọc SOCKS5 ──► lọc đích ──► mở TCP ra Internet│
│                                            (server.py, chạy ngầm)          │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 3.2 Quy trình dẫn xuất khóa

| Giá trị | Công thức | Dùng ở đâu |
|---|---|---|
| Khóa riêng server | `SHA-256("p2p-proxy-server:" + SECRET)` | `EndpointOptions.secret_key` của Máy 2 |
| Khóa riêng client | `SHA-256("p2p-proxy-client:" + SECRET)` | `EndpointOptions.secret_key` của Máy 1 |
| ALPN | `p2p-socks5/<16 hex SHA-256("p2p-proxy-alpn:" + SECRET)>` | Server chỉ chấp nhận ALPN này; client gửi ALPN này khi dial |
| Khóa công khai server | `SecretKey.from_bytes(server_seed).public()` | Client dùng làm đích kết nối (EndpointId) |
| Khóa công khai client | `SecretKey.from_bytes(client_seed).public()` | Server dùng để so khớp `remote_id` |

Việc sinh khóa công khai lấy từ chính thư viện iroh (`SecretKey.from_bytes(seed).public()`), nên kết quả khớp tuyệt đối với danh tính mà endpoint tự đăng ký.

### 3.3 Luồng bắt tay và truyền dữ liệu

1. Người dùng bấm **BẬT PROXY NGAY** trên Dashboard. Client dẫn xuất khóa, tạo endpoint iroh, gọi `endpoint.connect(EndpointAddr(server_id, None, []), alpn)`. Địa chỉ đích chỉ chứa `EndpointId`; iroh tự discovery và thiết lập đường truyền (trực tiếp hoặc qua relay).
2. Kết nối QUIC được thiết lập xong (TLS 1.3 xác thực hai phía). Client xác nhận đã nối thông tới Máy 2 rồi mới mở cổng SOCKS5 `127.0.0.1:1080` và chuyển trạng thái sang `RUNNING`.
3. Trình duyệt gửi bắt tay SOCKS5 tới cổng cục bộ. Client mở một luồng hai chiều tới Máy 2 và chuyển nguyên byte luồng TCP cục bộ vào luồng iroh.
4. Máy 2 đọc bắt tay SOCKS5 từ luồng: chọn phương thức `0x00`, đọc yêu cầu `CONNECT`, kiểm tra đích bằng bộ lọc chống mạng nội bộ, mở socket TCP tới đích, gửi hồi đáp SOCKS5 rồi nối 2 chiều giữa luồng iroh và socket TCP.
5. Khi một trong hai phía đóng, phía còn lại nhận tín hiệu kết thúc luồng (`finish`) và đóng socket tương ứng; mọi luồng được dọn dẹp độc lập.

### 3.4 Xác thực hai chiều

- **Phía server**: sau khi nhận kết nối, server lấy `remote_id` (EndpointId được chứng minh qua TLS) và so sánh với khóa công khai dẫn xuất từ `client_seed` bằng `hmac.compare_digest`. Sai thì ghi log `[TƯỜNG LỬA] Đã chặn thiết bị lạ` và đóng kết nối mã lỗi 1. Vì danh tính do TLS của iroh bảo đảm, kẻ tấn công không thể mạo danh `client_seed` nếu không biết `SECRET`.
- **Phía client**: client chỉ kết nối tới `EndpointId` dẫn xuất từ `server_seed`; không thể biết trước khóa này nếu không có `SECRET`, nên không thể bị dẫn sang máy chủ giả.
- **Lớp ALPN phụ trợ**: ALPN cũng dẫn xuất từ `SECRET`, nên ngay cả khi biết `EndpointId` của Máy 2, một chương trình khác không đoán được ALPN để bắt tay.

### 3.5 Lọc đích nội bộ

Thứ tự xử lý tại server:

```
yêu cầu CONNECT (host, port)
      │
      ├─ host là IP literal? ──► is_public_ip(host)? ── không ──► REP 0x02
      │                                │ có
      │                                ▼
      └─ host là tên miền ──► getaddrinfo(host, port)
                                   │
                                   ├─ rỗng ──► REP 0x04
                                   ├─ có bất kỳ IP không công cộng ──► REP 0x02
                                   └─ chọn IP (ưu tiên IPv4) ──► mở kết nối
```

### 3.6 Local Dashboard và chống CSRF

Dashboard là máy chủ HTTP nhúng dùng `http.server.ThreadingHTTPServer`, chỉ nghe `127.0.0.1:8787`. Giao diện HTML/CSS/JS được nhúng trong mã nguồn, tự gọi `/api/status` mỗi 1,5 giây để cập nhật trạng thái, IP thoát, số kết nối, dung lượng đã truyền và nhật ký. Các API điều khiển gồm `/api/start`, `/api/stop`, `/api/refresh-ip`, `/api/quit`.

Vì API điều khiển không dùng xác thực, một trang web độc mở trong trình duyệt có thể gửi POST tới `127.0.0.1:8787` để tắt proxy (cross-site request forgery). Do đó mọi yêu cầu phải:

- có header `Host` đúng `127.0.0.1:8787` hoặc `localhost:8787`;
- nếu có `Origin` thì phải nằm trong tập origin cục bộ của chính ứng dụng;
- nếu có `Sec-Fetch-Site` thì phải là `same-origin` hoặc `none`.

Phản hồi API thêm `Cache-Control: no-store` và `X-Content-Type-Options: nosniff`.

### 3.7 Tự hồi phục và hủy an toàn

- Server bọc toàn bộ vòng nhận kết nối trong `try/except`: mất mạng hay lỗi endpoint đều đóng sạch rồi tạo lại endpoint sau 10 giây.
- Client lưu `asyncio.Task` của quá trình khởi động. Khi người dùng bấm tắt lúc đang `STARTING`, `_stop_coro` hủy task đó và chờ dọn dẹp, nên không xảy ra tình trạng "đã tắt nhưng vài giây sau tự chuyển sang RUNNING".
- Nếu đường hầm bị đứt khi đang chạy, lần mở luồng kế tiếp nhận lỗi, client xóa tham chiếu kết nối cũ và tự kết nối lại một lần trước khi báo lỗi.

---

## Chương 4. Cài đặt

### 4.1 Cấu trúc mã nguồn

```
├── server.py                  # Máy 2: endpoint iroh + SOCKS5 server + lọc đích
├── client.py                  # Máy 1: ClientEngine + SOCKS5 local + Dashboard nhúng
├── requirements.txt           # iroh>=1.2,<2  (thư viện ngoài duy nhất)
├── scripts/
│   ├── 1-Bat-Va-Tu-Khoi-Dong.bat
│   └── 2-Tat-Va-Go-Bo.bat
├── tests/test_e2e.py          # Kiểm thử end-to-end
├── docs/BAO-CAO-LAP-TRINH-MANG.md / .docx
└── README.md
```

Chỉ dùng module chuẩn của Python (`asyncio`, `socket`, `ssl`, `http.server`, `ipaddress`, `hashlib`, `hmac`, `urllib`, `json`) cộng thêm thư viện `iroh`.

### 4.2 `server.py`

Các thành phần chính:

- `derive_credentials(SECRET)`: dẫn xuất seed server, khóa công khai client kỳ vọng và ALPN.
- `bind_endpoint_with_seed(seed, alpns)`: tạo `iroh.EndpointOptions(preset=iroh.preset_n0(), secret_key=seed, alpns=alpns)` rồi `await iroh.Endpoint.bind(...)`.
- `is_public_ip(ip_str)` và `resolve_public_target(host, port)`: bộ lọc chống mạng nội bộ đã mô tả ở mục 3.5.
- `IrohBufReader`: bộ đệm cho `RecvStream` để đọc chính xác N byte bất kể cách chia gói của QUIC. Cần thiết vì luồng iroh là luồng byte, không bảo toàn ranh giới thông điệp SOCKS5.
- `handle_socks5_stream(bi)`: cài đặt máy trạng thái SOCKS5, mở kết nối đích và chuyển tiếp hai chiều bằng hai coroutine `iroh_to_tcp`/`tcp_to_iroh` chạy song song bởi `asyncio.gather`.
- `handle_incoming(incoming, expected_client_pub, tasks)`: xác thực `remote_id`, vòng lặp `accept_bi` sinh task cho từng luồng.
- `main()`: vòng lặp siêu nhận (supervisor) tự khởi tạo lại endpoint khi lỗi.

Điểm khó là thời gian sống của luồng: khi đọc hết dữ liệu từ `RecvStream` (trả về `bytes` rỗng), server gọi `target_writer.write_eof()` để đóng phần ghi của TCP nhưng vẫn tiếp tục đọc chiều ngược lại cho tới khi đích đóng.

### 4.3 `client.py`

- `ClientEngine` chạy một vòng lặp asyncio trong luồng nền, giao tiếp với luồng chính qua `threading.RLock` và `asyncio.run_coroutine_threadsafe`. Cách này cho phép máy chủ HTTP đồng bộ của Dashboard điều khiển engine mà không chặn giao diện.
- Trạng thái gồm `STOPPED → STARTING → RUNNING → STOPPING`; UI ánh xạ trạng thái sang nhãn, màu badge và khóa/ mở các ô nhập.
- `_handle_local_client` nối socket TCP cục bộ với luồng iroh; `open_bi` được thử lại một lần khi đường hầm vừa đứt.
- `refresh_ips_async` chạy trong luồng riêng: lấy IP gốc qua `api.ipify.org`, rồi nếu proxy đang bật thì gửi yêu cầu SOCKS5 + TLS thủ công tới `api.ipify.org` và `api6.ipify.org` để hiển thị IP thoát IPv4/IPv6.
- Dashboard nhúng HTML `HTML_UI`, được mở thành cửa sổ ứng dụng bằng `msedge.exe --app=...` nếu có Edge, nếu không thì mở trình duyệt mặc định.

### 4.4 Đóng gói

```
pip install pyinstaller
pyinstaller --noconsole --onedir --collect-all iroh --name ProxyMay2 server.py
pyinstaller --noconsole --onedir --collect-all iroh --name ProxyMay1 client.py
```

Hai tệp `.bat` trong `scripts/` được đặt cạnh `ProxyMay2.exe`: tệp thứ nhất tạo shortcut trong thư mục Startup của Windows (tự chạy cùng hệ thống) rồi khởi động chương trình; tệp thứ hai dừng tiến trình và xóa shortcut.

### 4.5 Rà soát lỗi và sửa chữa

Bản mã nguồn ban đầu được rà soát trên `iroh` 1.2.0 và sửa các lỗi sau:

| # | Vị trí | Vấn đề | Hậu quả | Cách sửa |
|---|---|---|---|---|
| 1 | `derive_credentials` cả hai phía | Tự cài lại phép nhân đường cong Ed25519 (khoảng 40 dòng) | Chậm, khó bảo trì, rủi ro sai sót | Dùng `iroh.SecretKey.from_bytes(seed).public()`; kiểm chứng khớp công thức cũ |
| 2 | `client.py` – `make_server_target` | Gọi `iroh.EndpointAddr(pk)` / `EndpointAddr(pk, [])`; chữ ký `iroh` 1.2.0 yêu cầu đủ 3 tham số `(id, relay_url, addresses)` | Ném `TypeError`, client không kết nối được | `iroh.EndpointAddr(EndpointId.from_bytes(pub), None, [])` |
| 3 | Cả hai phía – bind endpoint | Truyền đối tượng `iroh.SecretKey` vào `EndpointOptions.secret_key` (trường này nhận `bytes`) | `TypeError`, phải thử lại vô ích | Truyền thẳng mảng 32 byte seed |
| 4 | `client.py` – `ClientEngine.start` | Gọi `add_log()` khi đang giữ `threading.Lock` | Deadlock khi `SECRET`/cổng không hợp lệ | Đổi sang `threading.RLock`, kiểm tra đầu vào trong khối khóa rồi ghi log sau |
| 5 | `client.py` – `_start_coro` / `_stop_coro` | Không lưu task khởi động nên bấm TẮT lúc đang `STARTING` không hủy được | Vài giây sau khi tắt, trạng thái tự chuyển sang RUNNING | Lưu `_start_task`, hủy và chờ dọn dẹp trong `_stop_coro`; xử lý `CancelledError` trong `_start_coro` |
| 6 | `client.py` – `do_POST` | Không kiểm tra `Origin` | CSRF: trang web lạ POST tới localhost tắt/bật được proxy | Kiểm tra `Origin` + `Sec-Fetch-Site`, thêm header `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` |
| 7 | `client.py` – `fetch_ip_via_socks5_sync` | `socket.create_connection` nằm ngoài khối `try` | Luồng nền ném traceback khi proxy vừa tắt | Bao toàn bộ thân hàm trong `try/except` |
| 8 | `server.py` – `handle_socks5_stream` | `except (asyncio.CancelledError, EOFError, Exception): pass` nuốt cả `CancelledError` | Task bị hủy không kết thúc đúng cách | `except asyncio.CancelledError: raise` rồi mới `except Exception` |
| 9 | `client.py` – `start()` | `secret` từ JSON có thể là số → `.strip()` lỗi | API 500 | Ép kiểu chuỗi, kiểm tra độ dài/cổng trước khi nhận |
| 10 | `client.py` – `start()` | Không kiểm tra trạng thái hiện tại | Gọi chồng khi đang STARTING/RUNNING | Chỉ khởi động khi trạng thái là `STOPPED` |

---

## Chương 5. Kiểm thử và đánh giá

### 5.1 Môi trường

- Hệ điều hành: Linux (Ubuntu), Python 3.12.3
- Thư viện: `iroh` 1.2.0 (cài trong virtualenv), `pyinstaller` (đóng gói trên Windows)
- Mạng kiểm thử: máy có Internet; hai tiến trình chạy trên cùng máy nên iroh tự discovery qua DNS/pkarr, đường truyền có thể đi trực tiếp hoặc qua relay `n0`.

### 5.2 Kịch bản kiểm thử

Công cụ: `tests/test_e2e.py` — khởi động `server.py` bằng tiến trình con, tạo `ClientEngine`, thực hiện các kịch bản dưới đây rồi in kết quả. Mỗi giai đoạn được ghi nhận thời gian từ lúc bắt đầu test.

| Mã | Kịch bản | Kỳ vọng | Kết quả thực tế | Thời điểm ghi nhận |
|---|---|---|---|---|
| TC01 | Khởi động `server.py` | Tệp `server.log` có dòng "SẴN SÀNG" | Đạt – log ghi Node ID `8f68207e9d` | 3,3 s |
| TC02 | Client kết nối bằng đúng `SECRET` | Trạng thái `RUNNING`, cổng `127.0.0.1:1091` mở | Đạt – kết nối tới Máy 2 thành công | 3,9 s |
| TC03 | Gửi SOCKS5 CONNECT tới 7 đích nội bộ: `127.0.0.1:80`, `localhost:80`, `10.0.0.1:80`, `192.168.1.1:80`, `172.16.0.1:80`, `100.64.0.1:80`, `169.254.169.254:80` | Hồi đáp `REP = 0x02`, server ghi log `[CHẶN LAN]` cho từng đích | Đạt cả 7 yêu cầu, log đủ 7 dòng chặn | ngay sau TC02 |
| TC04 | SOCKS5 CONNECT tới `example.com:80`, gửi `GET /` | Kết nối thành công, phản hồi HTTP có mã `200` | Đạt – dòng trạng thái đầu tiên chứa `200` | 4,0 s |
| TC05 | Gọi `GET /api/status` của Dashboard | HTTP 200, JSON có `status = RUNNING`, đúng số cổng | Đạt | 4,0 s |
| TC06 | Gửi `POST /api/stop` kèm `Origin: https://evil.example` | HTTP 403, proxy vẫn bật | Đạt – HTTP 403 | 4,0 s |
| TC07 | Bấm tắt proxy | Trạng thái chuyển `STOPPED`, giải phóng cổng SOCKS5 | Đạt | 7,0 s |
| TC08 | Bật với `SECRET` sai (`sai-mat-khau-999`) | Không thể kết nối, trở về `STOPPED`, có log cảnh báo | Đạt – bị từ chối sau khoảng 3,6 s | 10,6 s |

Ngoài ra, một phép kiểm tra đơn lẻ xác nhận khóa công khai sinh từ công thức cũ (cài tay Ed25519) khớp hoàn toàn với `iroh.SecretKey.from_bytes(seed).public()` trên 4 vector thử (seed có hệ số nhỏ, ngẫu nhiên, toàn 0, toàn 0xFF), chứng minh việc thay thế ở sửa lỗi số 1 không làm thay đổi danh tính endpoint.

### 5.3 Đánh giá

- **Thời gian thiết lập**: server sẵn sàng ~3,3 s; từ lúc bấm BẬT đến khi cổng SOCKS5 hoạt động ~0,6 s (sau khi server đã lên).
- **Độ trễ thêm**: trong kịch bản TCP ngắn tới `example.com`, phần truyền dữ liệu diễn ra trong khoảng 0,1 s; đây chỉ là quan sát định tính vì mạng thử nghiệm đi qua Internet.
- **An toàn**: bộ lọc nội bộ hoạt động đúng với cả dạng IP literal lẫn tên miền; xác thực hai chiều chặn được client sai khóa (TC08 bị từ chối ở tầng TLS/ALPN trước khi tới SOCKS5); CSRF bị chặn (TC06).
- **Tự hồi phục**: chưa có kịch bản cắt mạng tự động trong test; cơ chế vòng lặp thử lại 10 giây được cài đặt trong `server.py` và việc kết nối lại khi đường hầm đứt nằm trong `_open_stream`.

### 5.4 Hạn chế

1. Chỉ hỗ trợ SOCKS5 `CONNECT` trên TCP; ứng dụng cần UDP hoặc `BIND` (một số game, gọi thoại) không đi qua được.
2. `SECRET` lưu dạng rõ trong mã nguồn hoặc `client_config.json`; mô hình chia sẻ khóa đối xứng nên lộ `SECRET` là mất quyền kiểm soát.
3. Khi hai máy không thể kết nối trực tiếp, lưu lượng đi qua relay `n0` của nhà cung cấp preset (vẫn mã hóa đầu cuối nhưng giảm thông lượng và phụ thuộc bên thứ ba).
4. Chưa có giới hạn băng thông, số kết nối tối đa hay danh sách chặn theo tên miền.
5. Mỗi kết nối TCP của trình duyệt tạo một luồng iroh mới; với trang web mở nhiều kết nối đồng thời, chi phí mở luồng nhỏ nhưng có thể cấu hình thêm.
6. Bản thân Dashboard trả `SECRET` trong `/api/status` cho mục đích hiển thị; ai có quyền truy cập localhost của Máy 1 đã có quyền dùng máy, nên mức đánh đổi này chấp nhận được trong phạm vi đồ án.

---

## Chương 6. Kết luận

Đồ án đã hoàn thành mục tiêu: hai máy tự tìm nhau chỉ bằng một chuỗi `SECRET`, thiết lập đường hầm mã hóa P2P bằng `iroh`, mở cổng SOCKS5 cục bộ trên Máy 1, xác thực khóa hai chiều ở cả phía client và server, chặn mọi đích thuộc mạng nội bộ phía Máy 2, và cung cấp giao diện điều khiển trực quan trên Máy 1. Mã nguồn chỉ cần một thư viện ngoài duy nhất là `iroh`; các phần còn lại sử dụng module chuẩn Python.

Quá trình rà soát đã phát hiện và sửa 10 lỗi trong bản nháp ban đầu, trong đó ba lỗi chặn (sai chữ ký `EndpointAddr`, deadlock `Lock`, và race condition khi tắt lúc đang khởi động) và một lỗ hổng CSRF trên API local. Kết quả kiểm thử end-to-end đạt toàn bộ 8 kịch bản.

Hướng phát triển:

1. Hỗ trợ `UDP ASSOCIATE` bằng datagram của iroh cho DNS và trò chơi.
2. Thêm hàng đợi giới hạn băng thông theo kết nối, xác thực người dùng cục bộ cho SOCKS5 (phương thức `0x02`).
3. Mã hóa `SECRET` trong cấu hình bằng DPAPI/Keychain, hoặc chuyển sang mô hình khóa công khai kèm danh sách cho phép.
4. Bổ sung kịch bản kiểm thử cắt mạng, đo thông lượng và độ trễ khi đi qua relay so với kết nối trực tiếp.
5. Đóng gói tự động bằng GitHub Actions cho cả Windows và Linux.

---

## Tài liệu tham khảo

1. M. Leech, M. Ganis, Y. Lee, R. Kuris, D. Koblas, L. Jones, *SOCKS Protocol Version 5*, RFC 1928, March 1996.
2. D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang, *High-speed high-security signatures*, Journal of Cryptographic Engineering, 2012 (Ed25519).
3. Tài liệu iroh: https://docs.iroh.computer – Endpoint, EndpointId, ALPN, discovery, relay.
4. R. Fielding, M. Nottingham, J. Reschke, *HTTP Semantics*, RFC 9110, June 2022 (khái niệm Origin, Sec-Fetch-Site thuộc Fetch Metadata Request Headers của W3C).
5. J. Postel, *Transmission Control Protocol*, RFC 793, September 1981.
6. RFC 1918 (Address Allocation for Private Internets), RFC 6598 (Shared Address Space / CGNAT), RFC 4193 (Unique Local IPv6 Unicast Addresses).
7. Python Software Foundation, *asyncio — Asynchronous I/O*, *ipaddress — IPv4/IPv6 manipulation library*, *http.server — HTTP servers*, Python 3.12 Documentation.

---

## Phụ lục A. Hướng dẫn cài đặt và sử dụng

1. Cài Python 3.10 trở lên; cài thư viện: `pip install -r requirements.txt`.
2. Đặt `SECRET` giống nhau trong `server.py` (biến `SECRET`) và `client.py` (biến `DEFAULT_SECRET`), hoặc nhập trên Dashboard (lưu vào `client_config.json`). `SECRET` tối thiểu 6 ký tự.
3. Máy 2: chạy `python server.py` (hoặc bản `.exe` đã đóng gói, chạy ngầm, tự khởi động cùng Windows bằng `.bat`).
4. Máy 1: chạy `python client.py` hoặc `ProxyMay1.exe`; cửa sổ Dashboard mở ra tại `http://127.0.0.1:8787`.
5. Bấm **BẬT PROXY NGAY**, chờ vài giây đến khi badge chuyển **ĐANG BẬT** và ô IP thoát hiển thị IP của Máy 2.
6. Cấu hình trình duyệt dùng proxy SOCKS5 `127.0.0.1:1080` (để trống user/password). Có thể kiểm tra nhanh bằng `curl --socks5-hostname 127.0.0.1:1080 https://api.ipify.org`.
7. Khi cần tắt hẳn: bấm **Thoát hẳn ứng dụng** trên Dashboard (Máy 1) và chạy `2-Tat-Va-Go-Bo.bat` trên Máy 2 nếu muốn gỡ khỏi Startup.
