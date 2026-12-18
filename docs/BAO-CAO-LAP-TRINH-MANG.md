# BÁO CÁO ĐỒ ÁN MÔN HỌC: LẬP TRÌNH MẠNG

## Xây dựng hệ thống proxy P2P SOCKS5 xuyên NAT bằng QUIC/Iroh, xác thực hai chiều Ed25519 và phòng chống SSRF/anti-LAN

> Ghi chú biên tập: phiên bản báo cáo này cập nhật toàn bộ số liệu đo thực nghiệm, kiến trúc bản gia cố (`hardened/`) và 10 hình minh họa kèm theo trong `docs/figs/`.

## Tóm tắt

Đồ án xây dựng một hệ thống proxy cá nhân kiểu peer-to-peer gồm hai chương trình Python độc lập: **Máy 1 (client)** chạy Local Dashboard và mở cổng SOCKS5 tại `127.0.0.1:1080`; **Máy 2 (server)** chạy ngầm không giao diện, đóng vai trò cổng ra Internet. Hai máy chỉ cần dùng chung một chuỗi `SECRET`: từ chuỗi này mỗi bên tự dẫn xuất cặp khóa Ed25519, nhãn ALPN và danh tính endpoint trên mạng P2P của thư viện `iroh`, nên không cần trao đổi ticket hay biết trước địa chỉ IP. Mỗi kết nối TCP của trình duyệt được ánh xạ thành một luồng hai chiều QUIC/TLS 1.3 qua đường hầm; Máy 2 xác thực khóa công khai của Máy 1 và chặn cứng mọi đích thuộc mạng nội bộ (loopback, RFC 1918, CGNAT, link-local, dải đặc biệt RFC 5737/2544, IPv6 ULA/site-local…).

Kết quả kiểm thử end-to-end đạt **8/8 kịch bản**: máy chủ sẵn sàng sau 3,3 giây, Máy 1 chuyển sang `RUNNING` sau 3,9 giây, cả 7 đích nội bộ bị từ chối với mã SOCKS5 `0x02`, yêu cầu tới `example.com:80` trả HTTP 200 qua đường hầm, POST mang `Origin` lạ bị chặn 403 và client dùng sai `SECRET` bị từ chối. Bộ kiểm thử bộ lọc địa chỉ trên 40 ca biên đạt **40/40** sau khi gia cố (bản đầu 37/40); phép đo mật mã cho thấy Ed25519 dùng tọa độ mở rộng nhanh hơn **51,5 lần** so với bản affine tự cài đặt (2,924 ms so với 150,491 ms) và hàm dẫn xuất khóa `scrypt(N=16384, r=8, p=1)` đắt hơn SHA-256 một vòng khoảng **48.900 lần**, làm tăng mạnh chi phí dò mật khẩu ngoại tuyến.

**Từ khóa:** SOCKS5, NAT traversal, QUIC, iroh, Ed25519, ALPN, SSRF, anti-LAN, proxy P2P.

## Chương 1. Giới thiệu

### 1.1 Bối cảnh và động lực

Phần lớn người dùng Internet hiện nay nằm sau NAT của nhà cung cấp dịch vụ (ISP) hoặc NAT của bộ định tuyến gia đình, không có địa chỉ IPv4 công cộng và không thể mở cổng ra ngoài. Các giải pháp proxy truyền thống đòi hỏi máy chủ có IP công khai, cấu hình tường lửa và chứng chỉ, hoặc phải trao đổi một vé kết nối (ticket/token) dài dễ hết hạn. Mạng ngang hàng hiện đại giải quyết bài toán địa chỉ bằng cơ chế tìm đường tự động (discovery) và chuyển tiếp (relay), đồng thời xác thực danh tính bằng khóa công khai thay vì chứng chỉ do tổ chức cấp.

Đề tài khai thác thư viện `iroh` (Rust, có ràng buộc Python) để tạo đường hầm mã hóa đầu-cuối giữa hai máy sau NAT, rồi đóng gói lưu lượng của trình duyệt theo giao thức SOCKS5 — chuẩn phổ biến được hỗ trợ sẵn bởi Firefox, Chrome, curl, SSH. Điểm khác biệt của đồ án là **không có bất kỳ mã kết nối/ticket nào được chép tay**: hai máy chỉ chia sẻ một chuỗi `SECRET` và tự tìm thấy nhau.

### 1.2 Mục tiêu

1. Hai máy tự tìm thấy nhau chỉ bằng một chuỗi `SECRET` chung, không cần chép tay mã ticket.
2. Xác thực hai chiều: server chỉ nhận đúng client có cùng `SECRET`; client chỉ kết nối tới đúng server có cùng `SECRET`.
3. Mở cổng SOCKS5 cục bộ trên Máy 1 để trình duyệt sử dụng trực tiếp.
4. Chặn tuyệt đối mọi yêu cầu tới địa chỉ mạng nội bộ ở phía server (chống SSRF và chặn truy cập LAN của Máy 2).
5. Cung cấp giao diện điều khiển trực quan chạy trên Máy 1; Máy 2 chạy ngầm và tự hồi phục khi mất mạng.
6. Đóng gói thành tệp thực thi `.exe` để dùng không cần cài Python trên máy đích.
7. Rà soát mã nguồn, sửa lỗi và tạo bản gia cố có kiểm thử định lượng.

### 1.3 Phạm vi

- Chỉ hỗ trợ lệnh SOCKS5 `CONNECT` trên TCP (HTTP, HTTPS qua TLS, SSH…). Không hỗ trợ `BIND` và `UDP ASSOCIATE`.
- Chạy trên Windows (đóng gói `.exe`), mã nguồn chạy được trên cả Windows và Linux.
- Không sử dụng cơ sở dữ liệu hay máy chủ cấu hình tập trung; cấu hình nằm trong hằng `SECRET` và tệp `client_config.json` cạnh chương trình.
- Không triển khai cơ chế chống DPI/NGFW hay ngụy trang lưu lượng; đường hầm dùng QUIC/TLS 1.3 tiêu chuẩn của iroh.

### 1.4 Phương pháp và đóng góp

- **Phương pháp**: thiết kế theo tầng (mã hóa — đường hầm — điều khiển — ứng dụng), cài đặt thử nghiệm, rồi liên tục rà soát bằng kịch bản kiểm thử tự động (end-to-end, ca biên bộ lọc, vector chuẩn RFC 8032, đo thời gian).
- **Đóng góp kỹ thuật**: (i) lược đồ dẫn xuất khóa tất định từ `SECRET` cho cả khóa endpoint, ALPN; (ii) bộ lọc anti-SSRF chặt dựa trên `ipaddress` kèm chống DNS rebinding; (iii) Dashboard nhúng chống CSRF; (iv) bản gia cố Ed25519 tọa độ mở rộng, KDF scrypt và vòng đời luồng an toàn; (v) bộ số liệu thực nghiệm tái lập được.

### 1.5 Cấu trúc báo cáo

Chương 2 trình bày cơ sở lý thuyết (SOCKS5, NAT, QUIC, iroh, Ed25519, SSRF). Chương 3 phân tích và thiết kế hệ thống. Chương 4 mô tả cài đặt, đóng gói và các lỗi đã sửa. Chương 5 trình bày kiểm thử, số liệu đo hiệu năng và thảo luận bảo mật. Chương 6 kết luận và định hướng phát triển. Các phụ lục hướng dẫn cài đặt, cấu trúc bản gia cố và lệnh tái lập.

## Chương 2. Cơ sở lý thuyết

### 2.1 Giao thức SOCKS5 (RFC 1928)

SOCKS5 là giao thức proxy ở tầng phiên (tầng 5), độc lập với giao thức ứng dụng: một khi bắt tay xong, proxy chỉ chuyển tiếp luồng byte TCP thô nên có thể mang HTTP, HTTPS, SSH, FTP, SMTP… mà không cần giải mã TLS đầu-cuối. Hình 2 minh họa khác biệt giữa HTTP proxy (tầng 7, đọc/sửa header) và SOCKS5 proxy (tầng 5, mù nội dung).

![Hình 2. So sánh vị trí HTTP/HTTPS proxy (tầng 7) và SOCKS5 proxy (tầng 5) trên mô hình OSI](figs/fig2_http_vs_socks5.png)

SOCKS5 hoạt động qua ba bước:

1. **Chào hỏi (Greeting)**: client gửi `VER (0x05)`, `NMETHODS`, danh sách phương thức xác thực. Server chọn một phương thức; trong đồ án là `0x00` (không cần xác thực), vì bản thân đường hầm P2P đã xác thực và mã hóa.
2. **Yêu cầu (Request)**: client gửi `VER`, `CMD`, `RSV`, `ATYP`, `DST.ADDR`, `DST.PORT`. Với `CMD = 0x01` (CONNECT) và `ATYP`:
   - `0x01`: IPv4 4 byte;
   - `0x03`: tên miền, 1 byte độ dài + chuỗi;
   - `0x04`: IPv6 16 byte.
3. **Hồi đáp (Reply)**: server trả `VER`, `REP`, `RSV`, `ATYP`, `BND.ADDR`, `BND.PORT`. Các mã `REP` dùng trong đồ án: `0x00` thành công, `0x02` bị chặn bởi bộ quy tắc (bộ lọc chống mạng nội bộ), `0x04` không tìm thấy đích, `0x05` kết nối bị từ chối, `0x07` lệnh không hỗ trợ, `0x08` kiểu địa chỉ không hỗ trợ.

Sau bước 3, hai phía chuyển sang chế độ truyền dữ liệu thô hai chiều cho tới khi đóng kết nối. Ví dụ byte của một yêu cầu CONNECT tới `example.com:80`:

```
05 01 00 03 0B 65 78 61 6D 70 6C 65 2E 63 6F 6D 00 50
│  │  │  │  └─len=11└─"example.com"──────────────┘ └─port 80
│  │  │  └─ATYP=domain
│  │  └─RSV
│  └─CMD=CONNECT
└─VER=5
```

### 2.2 NAT và nhu cầu xuyên NAT

NAT (Network Address Translation) che giấu địa chỉ riêng của các thiết bị phía sau bộ định tuyến. Với NAT đối xứng (symmetric NAT) — rất phổ biến ở mạng di động, mạng doanh nghiệp — ánh xạ cổng nguồn phụ thuộc vào từng đích; hai máy đều sau NAT không thể mở kết nối vào nhau trực tiếp dù có đục lỗ (hole punching). Giải pháp điển hình gồm: (i) máy chủ chuyển tiếp (relay) công khai; (ii) tìm đường bằng DNS hoặc DHT (tiền tố “tìm địa chỉ theo khóa công khai”); (iii) đục lỗ khi NAT dạng cone (full-cone/restricted/port-restricted). Các thư viện như `iroh` kết hợp cả ba, nên tầng ứng dụng chỉ cần biết khóa công khai của đối phương.

Về bảo mật, NAT không phải tường lửa nhiều lớp: một khi proxy được mở, kẻ tấn công hoặc trang web độc hại có thể lợi dụng nó để tấn công thiết bị trong cùng LAN của Máy 2 (SSRF). Vì vậy bộ lọc đích (mục 2.6) là yêu cầu bắt buộc, không phải tùy chọn.

### 2.3 TCP + TLS so với QUIC và vấn đề head-of-line

TCP kết hợp TLS 1.3 cổ điển cần 2–3 vòng khứ hồi (RTT) để bắt tay xong: 1 RTT cho TCP (`SYN`/`SYN-ACK`/`ACK`) và 1–2 RTT cho TLS. Khi một kết nối TCP bị mất gói, toàn bộ luồng phía sau phải chờ truyền lại — hiện tượng **head-of-line blocking**. QUIC (RFC 9000, 9001) chạy trên UDP, tích hợp sẵn TLS 1.3, cho phép bắt tay 1 RTT (hoặc 0 RTT khi nối lại) và mã hóa riêng từng luồng: mất gói trên một luồng không chặn các luồng khác. Hình 3 tóm tắt hai khác biệt then chốt này.

![Hình 3. So sánh bắt tay TCP+TLS 1.3 với QUIC (A) và ảnh hưởng head-of-line khi mất gói (B)](figs/fig3_quic_vs_tcp.png)

Trong đồ án, mỗi kết nối SOCKS5 của trình duyệt được ánh xạ thành một luồng QUIC riêng; nhờ vậy trang web mở nhiều kết nối song song vẫn độc lập khi xảy ra mất gói.

### 2.4 Mạng ngang hàng với thư viện iroh

`iroh` là thư viện mạng P2P viết bằng Rust (bản Python gọi qua FFI/UniFFI), cung cấp:

- **Endpoint và EndpointId**: mỗi endpoint có một cặp khóa Ed25519; `EndpointId` chính là khóa công khai 32 byte. Danh tính peer được xác thực ngay trong bắt tay TLS 1.3 của QUIC nên không cần CA.
- **ALPN**: nhãn giao thức ứng dụng trong TLS; hai bên chỉ nói chuyện được khi ALPN khớp. Đồ án dẫn xuất ALPN từ `SECRET` để thêm một lớp xác thực phụ trợ.
- **Discovery và relay**: khi chỉ biết `EndpointId`, iroh tự tìm địa chỉ qua hệ thống DNS/pkarr và dùng relay của preset `n0` để chuyển tiếp khi hai máy không thể đục lỗ NAT trực tiếp. Toàn bộ dữ liệu trên đường hầm vẫn được mã hóa đầu cuối.
- **Stream hai chiều**: sau khi kết nối, mỗi bên có thể mở nhiều luồng (`open_bi`/`accept_bi`), mỗi luồng có hai chiều đọc/ghi độc lập. Đây là đơn vị ánh xạ 1–1 với một kết nối SOCKS5.
- **EndpointAddr**: trong iroh 1.2.0, `EndpointAddr(id, relay_url, addresses)` yêu cầu đủ ba trường khi client dial tới máy chủ chỉ với `EndpointId` (mục 4.5 bàn về lỗi này).

### 2.5 Ed25519 và dẫn xuất khóa từ SECRET

Ed25519 (Bernstein và cộng sự 2012, chuẩn hóa RFC 8032) là chữ ký số trên đường cong twisted Edwards; khóa riêng 32 byte sinh khóa công khai 32 byte. Bản cài đặt thuần Python (không phụ thuộc thư viện mật mã ngoài) chạy phép nhân điểm theo tọa độ affine — mỗi phép cộng điểm cần một phép nghịch đảo modulo nên chậm; bản gia cố chuyển sang tọa độ mở rộng `(X, Y, Z, T)` để chỉ thực hiện **một** phép nghịch đảo ở cuối (mục 4.6, đo tại mục 5.5).

Thay vì nhập ticket, đồ án dùng hàm băm theo miền tách biệt để sinh khóa:

- `server_seed = SHA-256("p2p-proxy-server:" + SECRET)`
- `client_seed = SHA-256("p2p-proxy-client:" + SECRET)`
- `alpn = "p2p-socks5/" + hex(SHA-256("p2p-proxy-alpn:" + SECRET))[:16]`

Bản gia cố thay ba hàm băm đơn giản bằng một khóa chủ sinh chậm (`scrypt`, tham số N=16384, r=8, p=1, salt cố định) rồi dùng HMAC-SHA256 với các nhãn `server-ed25519`, `client-ed25519`, `quic-alpn` để tách miền. Nhờ tách miền, khóa server và client độc lập nhau; nhờ hàm một chiều, chỉ ai biết `SECRET` mới tính được khóa riêng tương ứng với `EndpointId` đã định trước. Hai bên khớp nhau mà không cần trao đổi gì.

### 2.6 SSRF và chặn mạng nội bộ

SSRF (Server-Side Request Forgery) xảy ra khi kẻ tấn công điều khiển được đích mà máy chủ kết nối tới. Với một proxy SOCKS5, kẻ tấn công có thể nhắm loopback (dịch vụ nội bộ chỉ nghe 127.0.0.1), dải RFC 1918 (LAN), link-local `169.254.0.0/16` (đặc biệt `169.254.169.254` — metadata của dịch vụ đám mây), CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`, link-local `fe80::/10` hay địa chỉ IPv4 được ánh xạ trong IPv6. Do đó đích hợp lệ **phải là địa chỉ công cộng toàn cục**. Bộ lọc trong đồ án thực hiện:

- **IPv4**: dùng `ipaddress` và điều kiện `is_global`, `not is_private`, `not is_loopback`, `not is_link_local`, `not is_multicast`, `not is_reserved`, `not is_unspecified`, cộng thêm bảng chặn tường minh cho các dải đặc biệt: `0.0.0.0/8`, `100.64.0.0/10`, `192.0.0.0/24` (chứa PCP Anycast `192.0.0.9`), `192.0.2.0/24`, `192.88.99.0/24` (6to4 Relay cũ), `198.18.0.0/15` (benchmark), `198.51.100.0/24`, `203.0.113.0/24`, `240.0.0.0/4`.
- **IPv6**: chặn `::/96`, `::ffff:0:0:0/96` (SIIT), `64:ff9b::/96` và `64:ff9b:1::/48` (NAT64), `100::/64`, `2001::/32` (Teredo), `2001:db8::/32`, `2002::/16` (6to4), ULA `fc00::/7`, `fec0::/10` (site-local cũ); địa chỉ ánh xạ `::ffff:a.b.c.d` được chuyển về IPv4 để kiểm tra.
- **Tên miền**: phân giải **toàn bộ** bản ghi A/AAAA; nếu chỉ một bản ghi trỏ về mạng nội bộ thì từ chối cả yêu cầu. Sau đó server kết nối trực tiếp tới địa chỉ IP đã kiểm tra (không phân giải lại), loại bỏ DNS rebinding giữa lúc kiểm tra và lúc kết nối (TOCTOU).

## Chương 3. Phân tích và thiết kế hệ thống

### 3.1 Kiến trúc tổng thể

Hình 1 mô tả ba khối: Máy 1 (trình duyệt, Local Dashboard, ClientEngine), hạ tầng định vị/đường hầm iroh, và Máy 2 (tường lửa khóa công khai, bộ giải mã SOCKS5, bộ lọc anti-LAN, đầu ra Internet).

![Hình 1. Kiến trúc tổng thể hệ thống proxy P2P SOCKS5 xuyên NAT bằng QUIC/Iroh](figs/fig1_architecture.png)

Luồng điều khiển trong ngày gồm hai phần độc lập:

1. **Mặt phẳng điều khiển (Dashboard → ClientEngine)**: HTTP cục bộ trên `127.0.0.1:8787` nhận lệnh bật/tắt/cập nhật IP, đọc trạng thái và nhật ký từ ClientEngine qua vùng nhớ khóa.
2. **Mặt phẳng dữ liệu (Browser → SOCKS5 → QUIC → Internet)**: mỗi kết nối TCP cục bộ là một luồng iroh; Máy 2 mở một socket TCP ra Internet sau khi đã lọc đích.

### 3.2 Dẫn xuất khóa và định danh

Hình 4 và Bảng 1 mô tả quy trình dẫn xuất. Với bản gia cố, tầng đầu là scrypt (hoặc SHA-256 khi tắt scrypt), tầng sau là HMAC-SHA256 tách nhánh.

![Hình 4. Quy trình dẫn xuất ba nhánh khóa/ALPN từ chuỗi SECRET duy nhất](figs/fig4_key_derivation.png)

**Bảng 1.** Quy trình dẫn xuất khóa và định danh từ SECRET

| Giá trị | Công thức (bản gốc) | Công thức (bản gia cố) | Dùng ở đâu |
|---|---|---|---|
| Khóa riêng server | `SHA-256("p2p-proxy-server:" + SECRET)` | `HMAC(master, "server-ed25519")` | `EndpointOptions.secret_key` của Máy 2 |
| Khóa riêng client | `SHA-256("p2p-proxy-client:" + SECRET)` | `HMAC(master, "client-ed25519")` | `EndpointOptions.secret_key` của Máy 1 |
| ALPN | `p2p-socks5/` + 16 hex của SHA-256 miền `alpn` | `p2p-socks5/` + 16 hex của `HMAC(master, "quic-alpn")` | Server chỉ nhận ALPN này; client gửi khi dial |
| Khóa công khai server | `SecretKey(server_seed).public()` | `ed25519_public_key(server_seed)` (tọa độ mở rộng) | Client dùng làm đích kết nối (EndpointId) |
| Khóa công khai client | `SecretKey(client_seed).public()` | `ed25519_public_key(client_seed)` | Server dùng so khớp `remote_id` |
| Khóa chủ | — | `scrypt(SECRET, salt, N=16384, r=8, p=1, dklen=32)` | Đầu vào cho mọi nhánh HMAC |

Việc sinh khóa công khai ở bản gốc lấy từ chính thư viện iroh (`SecretKey.from_bytes(seed).public()`), bảo đảm khớp tuyệt đối với danh tính endpoint; bản gia cố cài lại Ed25519 bằng tọa độ mở rộng và đã đối chiếu khớp 3 vector chuẩn RFC 8032 §7.1.

### 3.3 Bắt tay và xác thực hai chiều

1. Người dùng bấm **BẬT PROXY NGAY**. Client dẫn xuất khóa, tạo endpoint iroh và gọi `endpoint.connect(EndpointAddr(server_id, None, []), alpn)`. Địa chỉ đích chỉ chứa `EndpointId`; iroh tự discovery và thiết lập đường truyền (trực tiếp hoặc qua relay).
2. Kết nối QUIC hoàn tất (TLS 1.3 xác thực hai phía). Client xác nhận đã nối thông tới Máy 2 rồi mới mở cổng SOCKS5 `127.0.0.1:1080` và chuyển trạng thái sang `RUNNING`.
3. Trình duyệt bắt tay SOCKS5 tới cổng cục bộ; client mở một luồng hai chiều tới Máy 2 và chuyển nguyên byte của socket cục bộ vào luồng iroh.
4. Máy 2 đọc bắt tay SOCKS5 từ luồng, kiểm tra đích bằng bộ lọc, mở socket TCP tới đích, gửi hồi đáp SOCKS5 rồi nối hai chiều giữa luồng iroh và socket TCP.
5. Khi một phía đóng, phía còn lại nhận tín hiệu kết thúc (`finish`/EOF) và đóng đầu tương ứng; mọi luồng được dọn dẹp độc lập.

**Xác thực hai chiều:**

- **Phía server**: `remote_id` (EndpointId được TLS chứng minh) được so với khóa công khai dẫn xuất từ `client_seed` bằng `hmac.compare_digest`. Sai thì ghi log `[TƯỜNG LỬA] Đã chặn thiết bị lạ` và đóng kết nối mã 1. Kẻ tấn công không biết `SECRET` không thể mạo danh `client_seed`.
- **Phía client**: client chỉ kết nối tới `EndpointId` dẫn xuất từ `server_seed`; không thể biết trước khóa này nếu thiếu `SECRET`, nên không bị dẫn sang máy chủ giả.
- **Lớp ALPN phụ trợ**: ALPN cũng dẫn xuất từ `SECRET`; dù biết `EndpointId` của Máy 2, chương trình khác không đoán được ALPN để bắt tay.

### 3.4 Tuần tự xử lý một phiên SOCKS5

Hình 5 trình bày tuần tự xử lý từ lúc client dial tới Máy 2, qua bắt tay SOCKS5, lọc đích, tới chuyển tiếp dữ liệu và bán đóng (half-close) hai chiều.

![Hình 5. Sơ đồ tuần tự xử lý một kết nối SOCKS5 và cơ chế TCP half-close qua đường hầm](figs/fig5_sequence_socks5.png)

Điểm khó là thời gian sống của luồng khi đích đóng một chiều: khi `RecvStream` trả về `bytes` rỗng, server gọi `target_writer.write_eof()` để đóng phần ghi TCP nhưng vẫn tiếp tục đọc chiều còn lại cho tới khi đích đóng. Bản gia cố dùng `asyncio.wait(..., FIRST_COMPLETED)` để hủy chiều kia ngay khi có lỗi (mục 4.6).

### 3.5 Lọc đích chống SSRF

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
                                   └─ chọn IP ưu tiên IPv4 ──► mở kết nối tới đúng IP đã kiểm tra
```

Điểm cần lưu ý khi cài đặt: nếu phát hiện lỗi ở bất kỳ bản ghi nào thì **không** được bỏ qua bản ghi đó; đồng thời phải giữ lại địa chỉ IP đã kiểm tra để mở kết nối (`safe_ip`), không gọi phân giải tên miền lần hai. Chi tiết bảng chặn IPv4/IPv6 xem mục 2.6.

### 3.6 Local Dashboard và chống CSRF

Dashboard là HTTP server nhúng dùng `http.server.ThreadingHTTPServer`, chỉ nghe `127.0.0.1:8787`. Giao diện HTML/CSS/JS nhúng trong mã nguồn tự gọi `/api/status` mỗi 1,5 giây để cập nhật trạng thái, IP thoát, số kết nối, dung lượng truyền và nhật ký. Các API điều khiển: `POST /api/start`, `/api/stop`, `/api/refresh-ip`, `/api/quit`.

Vì API điều khiển không có đăng nhập, một trang web độc mở trong trình duyệt có thể gửi POST tới `127.0.0.1:8787` để tắt proxy (CSRF). Bản mã nguồn chính kiểm tra:

- `Host` phải là `127.0.0.1:8787` hoặc `localhost:8787`;
- nếu có `Origin` thì phải thuộc tập origin cục bộ; nếu có `Sec-Fetch-Site` thì phải là `same-origin` hoặc `none`;
- phản hồi API thêm `Cache-Control: no-store` và `X-Content-Type-Options: nosniff`.

Bản gia cố bổ sung thêm (mục 4.6): token `X-CSRF-Token` ngẫu nhiên nhúng vào HTML, kiểm tra `Origin` kể cả khi vắng `Origin` sẽ bị từ chối nếu method không an toàn, giới hạn `Content-Length` 16 KB và kiểm tra kiểu dữ liệu JSON.

### 3.7 Quản lý trạng thái và tự hồi phục

Hình 9 mô tả máy trạng thái của `ClientEngine` (bốn trạng thái `STOPPED → STARTING → RUNNING → STOPPING`) và vòng lặp tự hồi phục của server.

![Hình 9. Máy trạng thái ClientEngine (A) và vòng lặp tự hồi phục của server (B)](figs/fig9_state_selfheal.png)

- **Server** bọc toàn bộ vòng nhận kết nối trong `try/except`: mất mạng hoặc lỗi endpoint đều đóng sạch rồi tạo lại endpoint sau 10 giây.
- **Client** lưu task khởi động. Khi người dùng bấm tắt lúc đang `STARTING`, `_stop_coro` hủy task đó và chờ dọn dẹp, không xảy ra tình trạng “đã tắt nhưng vài giây sau tự chuyển sang RUNNING”.
- Nếu đường hầm đứt khi đang chạy, lần mở luồng kế tiếp nhận lỗi, client xóa tham chiếu kết nối cũ và tự kết nối lại một lần trước khi báo lỗi.

### 3.8 Mô hình đa luồng phía client

Hình 8 mô tả ba vùng: luồng chính phục vụ HTTP Dashboard, vùng nhớ chia sẻ có khóa (`threading.RLock`/Lock), và luồng nền chạy vòng lặp asyncio của ClientEngine. Hai vùng giao tiếp bằng `asyncio.run_coroutine_threadsafe` và `loop.call_soon_threadsafe`, nhờ đó giao diện không bị chặn khi mạng chậm.

![Hình 8. Kiến trúc đa mô hình trong client.py: threading cho Dashboard, asyncio cho mạng, vùng nhớ có khóa](figs/fig8_multimodel_client.png)

## Chương 4. Cài đặt

### 4.1 Tổ chức mã nguồn

```
├── server.py                  # Máy 2: endpoint iroh + SOCKS5 server + lọc đích
├── client.py                  # Máy 1: ClientEngine + SOCKS5 local + Dashboard nhúng
├── requirements.txt           # iroh>=1.2,<2  (thư viện ngoài duy nhất)
├── hardened/
│   ├── common.py              # Ed25519 tọa độ mở rộng + scrypt + derive_credentials
│   ├── server.py              # Máy 2 bản gia cố (bảng chặn đầy đủ, semaphore, bán đóng)
│   └── client_patch.py        # Vá CSRF, main_safe(), mở cửa sổ Edge an toàn
├── scripts/
│   ├── 1-Bat-Va-Tu-Khoi-Dong.bat
│   └── 2-Tat-Va-Go-Bo.bat
├── tests/
│   ├── test_e2e.py            # Kiểm thử end-to-end (8 kịch bản)
│   └── test_hardened.py       # RFC 8032, bộ lọc 40 ca, IrohBufReader, CSRF hook
├── docs/
│   ├── BAO-CAO-LAP-TRINH-MANG.md / .docx
│   ├── build_docx.py
│   └── figs/                  # 10 hình PNG + make_figures.py
└── README.md
```

Chỉ dùng module chuẩn của Python (`asyncio`, `socket`, `ssl`, `http.server`, `ipaddress`, `hashlib`, `hmac`, `urllib`, `json`, `secrets`, `logging`) cộng thêm thư viện `iroh`.

### 4.2 `server.py`

Các thành phần chính:

- `derive_credentials(SECRET)`: dẫn xuất seed server, khóa công khai client kỳ vọng và ALPN.
- `bind_endpoint_with_seed(seed, alpns)`: tạo `iroh.EndpointOptions(preset=iroh.preset_n0(), secret_key=seed, alpns=alpns)` rồi `await iroh.Endpoint.bind(...)`.
- `is_public_ip(ip_str)` và `resolve_public_target(host, port)`: bộ lọc anti-LAN (mục 2.6).
- `IrohBufReader`: bộ đệm cho `RecvStream` để đọc chính xác N byte bất kể cách chia gói của QUIC, vì luồng iroh là luồng byte, không bảo toàn ranh giới thông điệp SOCKS5.
- `handle_socks5_stream(bi)`: máy trạng thái SOCKS5, mở kết nối đích và chuyển tiếp hai chiều bằng hai coroutine `iroh_to_tcp`/`tcp_to_iroh` chạy song song bởi `asyncio.gather`.
- `handle_incoming(incoming, expected_client_pub, tasks)`: xác thực `remote_id`, vòng lặp `accept_bi` sinh task cho từng luồng.
- `main()`: vòng lặp giám sát, tự khởi tạo lại endpoint khi lỗi.

### 4.3 `client.py` và Local Dashboard

- `ClientEngine` chạy vòng lặp asyncio trong luồng nền, giao tiếp với luồng chính qua khóa và `asyncio.run_coroutine_threadsafe`.
- Trạng thái `STOPPED → STARTING → RUNNING → STOPPING`; UI ánh xạ sang nhãn, màu badge và khóa/mở ô nhập.
- `_handle_local_client` nối socket TCP cục bộ với luồng iroh; `open_bi` được thử lại một lần khi đường hầm vừa đứt.
- `refresh_ips_async` chạy trong luồng riêng: lấy IP gốc qua `api.ipify.org`, rồi nếu proxy đang bật thì gửi yêu cầu SOCKS5 + TLS thủ công tới `api.ipify.org` và `api6.ipify.org` để hiển thị IP thoát IPv4/IPv6.
- Dashboard nhúng HTML `HTML_UI`, mở thành cửa sổ ứng dụng bằng `msedge.exe --app=...` nếu có Edge, nếu không mở trình duyệt mặc định (Hình 10).

![Hình 10. Minh họa giao diện Local Dashboard (trái) và các nâng cấp bảo mật đã áp dụng cho API nội bộ](figs/fig10_dashboard_ui.png)

Lưu ý khi chỉnh sửa CSS/JS nhúng: HTML nằm trong chuỗi Python, các ký tự `*` đầu quy tắc CSS (`* { box-sizing: border-box; ... }`) có thể bị thay thành dấu gạch đầu dòng khi sao chép qua Markdown — cần kiểm tra để giao diện không vỡ (Hình 10 đã ghi chú lỗi này).

### 4.4 Đóng gói `.exe`

```bat
pip install pyinstaller
pyinstaller --noconsole --onedir --collect-all iroh --name ProxyMay2 server.py
pyinstaller --noconsole --onedir --collect-all iroh --name ProxyMay1 client.py
```

Hai tệp `.bat` trong `scripts/` được đặt cạnh `ProxyMay2.exe`: tệp thứ nhất tạo shortcut trong thư mục Startup (tự chạy cùng Windows) rồi khởi động chương trình; tệp thứ hai dừng tiến trình và xóa shortcut.

### 4.5 Rà soát lỗi bản mã nguồn chính

Bản ban đầu được rà soát trên `iroh` 1.2.0 và sửa các lỗi sau (Bảng 2).

**Bảng 2.** Các lỗi phát hiện và cách sửa trong bản mã nguồn chính

| # | Vị trí | Vấn đề | Hậu quả | Cách sửa |
|---|---|---|---|---|
| 1 | `derive_credentials` cả hai phía | Tự cài lại phép nhân đường cong Ed25519 (~40 dòng) | Chậm, khó bảo trì, dễ sai | Dùng `iroh.SecretKey.from_bytes(seed).public()`; đã kiểm chứng khớp công thức cũ |
| 2 | `client.py` – `make_server_target` | Gọi `EndpointAddr(pk)` thiếu tham số so với chữ ký iroh 1.2.0 | `TypeError`, client không kết nối được | `iroh.EndpointAddr(EndpointId.from_bytes(pub), None, [])` |
| 3 | Cả hai phía – bind endpoint | Truyền đối tượng `SecretKey` vào trường `secret_key` (nhận `bytes`) | `TypeError`, thử lại vô ích | Truyền thẳng mảng 32 byte seed |
| 4 | `client.py` – `start` | Gọi `add_log()` trong khi đang giữ `threading.Lock` | Deadlock khi `SECRET`/cổng không hợp lệ | Đổi sang `RLock`; kiểm tra input trong khối khóa, ghi log sau |
| 5 | `client.py` – `_start_coro`/`_stop_coro` | Không lưu task khởi động; bấm TẮT lúc `STARTING` không hủy được | Vài giây sau khi tắt, trạng thái tự chuyển sang RUNNING | Lưu `_start_task`, hủy và chờ dọn dẹp; bắt `CancelledError` |
| 6 | `client.py` – `do_POST` | Không kiểm tra `Origin` | CSRF: trang lạ POST tới localhost tắt/bật proxy | Kiểm tra `Origin` + `Sec-Fetch-Site`; thêm `no-store`, `nosniff` |
| 7 | `client.py` – `fetch_ip_via_socks5_sync` | `create_connection` nằm ngoài `try` | Thread nền ném traceback khi proxy vừa tắt | Bọc toàn bộ thân hàm |
| 8 | `server.py` – `handle_socks5_stream` | `except (CancelledError, EOFError, Exception)` nuốt `CancelledError` | Task bị hủy không kết thúc đúng cách | `except asyncio.CancelledError: raise` riêng rồi mới `except Exception` |
| 9 | `client.py` – `start` | `secret` từ JSON có thể là số → `.strip()` lỗi | API 500 | Ép kiểu chuỗi, kiểm tra độ dài/cổng trước khi nhận |
| 10 | `client.py` – `start` | Không kiểm tra trạng thái hiện tại | Gọi chồng khi đang STARTING/RUNNING | Chỉ khởi động khi `STOPPED` |

Ngoài ra kiểm tra khóa công khai sinh từ công thức thuần Python khớp hoàn toàn với `iroh.SecretKey.from_bytes(seed).public()` trên 4 vector thử (hệ số nhỏ, ngẫu nhiên, toàn 0x00, toàn 0xFF), chứng minh việc thay thế ở lỗi số 1 không làm đổi danh tính endpoint.

### 4.6 Bản gia cố trong `hardened/`

Phiên bản tăng cường tách thành ba tệp độc lập để dễ đối chiếu và thay thế từng phần (hướng dẫn tích hợp ở `hardened/README.md` và Phụ lục B). Bảng 3 tóm tắt các thay đổi chính.

**Bảng 3.** Các nâng cấp trong bản gia cố

| # | Hạng mục | Bản chính | Bản gia cố (`hardened/`) | Lợi ích / bằng chứng |
|---|---|---|---|---|
| 1 | Bộ lọc IP | `is_global` mặc định + CGNAT | Bảng chặn tường minh 8 dải IPv4 + 10 dải IPv6, thêm `is_site_local`, ánh xạ IPv4-mapped, ưu tiên IPv4 | 40/40 ca biên (bản chính 37/40) |
| 2 | Ed25519 công khai | Tọa độ affine, 2 phép nghịch đảo/bước | Tọa độ mở rộng (X,Y,Z,T), 1 phép nghịch đảo cuối | 2,924 ms so với 150,491 ms (≈51,5×); khớp 3 vector RFC 8032 |
| 3 | Dẫn xuất khóa | 3 hàm SHA-256 một vòng | Khóa chủ scrypt (N=16384, r=8, p=1) + HMAC-SHA256 tách nhánh | Đắt hơn ≈48.900× chi phí dò ngoại tuyến (60,64 ms so với 1,24 µs) |
| 4 | Chống slowloris | Chỉ chặn socket chờ dữ liệu | `wait_for` 10 s cho bắt tay SOCKS5, 15 s kết nối đích, 180 s idle | Mỗi bước có hạn thời gian |
| 5 | Chống cạn luồng | Không giới hạn | `Semaphore(256)` | Giới hạn số luồng đồng thời cho kết nối đến |
| 6 | Bán đóng TCP | `gather` hai chiều; một lỗi treo chiều kia | `asyncio.wait(FIRST_COMPLETED)`, hủy chiều còn lại khi lỗi, `write_eof()` khi đọc hết | Không treo task, đúng ngữ nghĩa FIN |
| 7 | CSRF Dashboard | Host + Origin/Sec-Fetch-Site | Thêm token `X-CSRF-Token` (so bằng `hmac.compare_digest`), kiểm tra Origin chặt, giới hạn body 16 KB, kiểm tra JSON là object, secret là chuỗi | Chặn request giả mạo, chặn payload lớn |
| 8 | Vòng đời `main()` | Tạo `ClientEngine` trước khi bind cổng | `main_safe()` bind trước; mở app lần hai chỉ mở cửa sổ | Không rò rỉ thread khi cổng bận |
| 9 | Mở Edge | `Path(os.environ.get(...))` khi biến rỗng | `open_app_window_safe()` bỏ qua biến rỗng | Không tạo đường dẫn tương đối lạ |
| 10 | Nhật ký | `open(..., "a")` không xoay vòng | `RotatingFileHandler` 2 MB × 3 tệp | Kiểm soát dung lượng log |

## Chương 5. Kiểm thử và đánh giá

### 5.1 Môi trường

- **End-to-end**: Ubuntu (Linux), Python 3.12.3, `iroh` 1.2.0 trong virtualenv, có Internet; hai tiến trình chạy trên cùng máy nên iroh tự discovery qua DNS/pkarr, đường truyền có thể trực tiếp hoặc qua relay `n0`.
- **Kiểm thử gia cố**: Python 3.10.16 (môi trường có sẵn của học phần); các phép đo mật mã chạy một lõi CPU.
- **Sinh biểu đồ và tệp Word**: Python 3.11.2, `matplotlib` 3.11.2, `numpy` 2.5.3, `python-docx` 1.2.0.

### 5.2 Kịch bản kiểm thử end-to-end

Công cụ: `tests/test_e2e.py` — khởi động `server.py` bằng tiến trình con, tạo `ClientEngine`, thực hiện các kịch bản dưới đây và ghi kết quả (Bảng 4).

**Bảng 4.** Kết quả kiểm thử end-to-end (8 kịch bản)

| Mã | Kịch bản | Kỳ vọng | Kết quả thực tế | Thời điểm |
|---|---|---|---|---|
| TC01 | Khởi động `server.py` | `server.log` có dòng “SẴN SÀNG” | Đạt – log ghi Node ID `8f68207e9d` | 3,3 s |
| TC02 | Client kết nối bằng đúng `SECRET` | `RUNNING`, cổng `127.0.0.1:1091` mở | Đạt – kết nối tới Máy 2 thành công | 3,9 s |
| TC03 | SOCKS5 CONNECT tới 7 đích nội bộ: `127.0.0.1:80`, `localhost:80`, `10.0.0.1:80`, `192.168.1.1:80`, `172.16.0.1:80`, `100.64.0.1:80`, `169.254.169.254:80` | `REP = 0x02`, server ghi `[CHẶN LAN]` cho từng đích | Đạt cả 7 yêu cầu, đủ 7 dòng log | ngay sau TC02 |
| TC04 | SOCKS5 CONNECT tới `example.com:80`, gửi `GET /` | Kết nối thành công, HTTP 200 | Đạt – dòng trạng thái đầu tiên chứa `200` | 4,0 s |
| TC05 | `GET /api/status` của Dashboard | HTTP 200, JSON `status = RUNNING`, đúng cổng | Đạt | 4,0 s |
| TC06 | `POST /api/stop` kèm `Origin: https://evil.example` | HTTP 403, proxy vẫn bật | Đạt – HTTP 403 | 4,0 s |
| TC07 | Bấm tắt proxy | Trạng thái `STOPPED`, giải phóng cổng SOCKS5 | Đạt | 7,0 s |
| TC08 | Bật với `SECRET` sai (`sai-mat-khau-999`) | Không kết nối được, trở về `STOPPED`, có log cảnh báo | Đạt – bị từ chối sau ~3,6 s | 10,6 s |

### 5.3 Kiểm thử bộ lọc chống SSRF / anti-LAN

Bộ kiểm thử `tests/test_hardened.py` đưa 40 địa chỉ biên qua hàm `is_public_ip` (bao gồm loopback, RFC 1918, CGNAT, link-local, PCP Anycast, TEST-NET, 6to4 Relay, IPv6 ULA/site-local/Teredo/NAT64, địa chỉ ánh xạ IPv4–IPv6 và chuỗi không phải IP). Kết quả: bản chính chặn đúng 37/40, bản gia cố chặn đúng **40/40** (Hình 6). Ba địa chỉ lọt ở bản chính:

- `192.0.0.9` — PCP Anycast (IETF Protocol Assignments, RFC 6887);
- `192.88.99.1` — 6to4 Relay Anycast cũ (RFC 7526);
- `fec0::1` — Site-local IPv6 đã bị bãi bỏ (RFC 3879).

![Hình 6. Luồng kiểm định anti-SSRF/ghi nhớ IP an toàn (A) và kết quả kiểm thử 40 địa chỉ biên trên hai phiên bản (B)](figs/fig6_antissrf_test.png)

Ngoài kiểm tra địa chỉ, bộ test cũng xác nhận: `is_allowed_remote` so khớp đúng cả dạng đối tượng có `to_bytes()` lẫn dạng chuỗi hex; `IrohBufReader` đọc đúng bắt tay SOCKS5 khi bị cắt thành từng byte và giữ nguyên 37 byte dữ liệu thêm vào (pipelining) qua `drain()`.

### 5.4 Kiểm thử mật mã và bộ đệm

- **RFC 8032 §7.1**: cả 3 vector khóa riêng → khóa công khai đều khớp với bản cài đặt tọa độ mở rộng.
- **Tách miền**: `server_seed ≠ client_seed`, `server_pub ≠ client_pub`; đổi một ký tự `SECRET` làm thay đổi 80–180 bit trong 256 bit của `server_pub` (tính chất avalanche); cùng `SECRET` + scrypt cho kết quả tất định.
- **`IrohBufReader`**: phân mảnh 1 byte và pipelining — đạt.

### 5.5 Đo hiệu năng

Bảng 5 tổng hợp số đo trên Python 3.10.16; Hình 7 biểu diễn trực quan.

**Bảng 5.** Thời gian sinh khóa công khai Ed25519 và chi phí dẫn xuất khóa

| Phép đo | Bản affine (ms) | Bản tọa độ mở rộng (ms) | Tăng tốc |
|---|---|---|---|
| Trung bình (n = 200) | 150,491 | 2,924 | 51,5× |
| Trung vị | 150,338 | 2,780 | 54,1× |
| p95 | 157,137 | 3,660 | 42,9× |

| Hàm dẫn xuất khóa | Thời gian/lần | Số lần thử/giây trên 1 CPU |
|---|---|---|
| SHA-256 một vòng (bản chính) | 1,24 µs | ~806.452 |
| scrypt N=16384, r=8, p=1 (bản gia cố) | 60,64 ms | ~16,5 |

![Hình 7. Kết quả đo hiệu năng mật mã: Ed25519 tọa độ mở rộng so với affine (A) và chi phí dò mật khẩu ngoại tuyến của SHA-256 so với scrypt (B)](figs/fig7_ed25519_kdf_bench.png)

Cột “số lần thử/giây” là ước lượng sức mạnh dò mật khẩu ngoại tuyến trên một lõi khi kẻ tấn công đã biết khóa công khai endpoint và `EndpointId` / ALPN để thử đoán `SECRET`. Với scrypt, chi phí mỗi lần thử tăng gần 49.000 lần, nên không gian mật khẩu cần thiết để dò khả thi tăng tương ứng.

### 5.6 Thảo luận bảo mật và hạn chế

- **Thời gian thiết lập**: server sẵn sàng ~3,3 s; từ lúc bấm BẬT đến khi cổng SOCKS5 hoạt động ~0,6 s (khi server đã lên).
- **Độ trễ thêm**: ở kịch bản TCP ngắn tới `example.com`, phần truyền dữ liệu diễn ra trong khoảng 0,1 s; đây là quan sát định tính vì mạng thử nghiệm đi qua Internet.
- **An toàn**: bộ lọc hoạt động với cả IP literal lẫn tên miền; xác thực hai chiều chặn client sai khóa (TC08 bị từ chối trước khi tới SOCKS5); CSRF bị chặn (TC06).

Hạn chế:

1. Chỉ hỗ trợ SOCKS5 `CONNECT` trên TCP; ứng dụng cần UDP hoặc `BIND` (một số game, gọi thoại) không đi qua được.
2. `SECRET` lưu dạng rõ trong mã nguồn hoặc `client_config.json`; mô hình khóa đối xứng nên lộ `SECRET` là mất quyền kiểm soát.
3. Khi hai máy không thể kết nối trực tiếp, lưu lượng đi qua relay `n0` của nhà cung cấp preset (vẫn mã hóa đầu cuối nhưng giảm thông lượng và phụ thuộc bên thứ ba).
4. Chưa có giới hạn băng thông hay danh sách chặn theo tên miền; bản gia cố mới giới hạn thời gian và số luồng.
5. Mỗi kết nối TCP của trình duyệt tạo một luồng iroh mới; trang web mở nhiều kết nối đồng thời có thể tạo chi phí luồng lớn.
6. Dashboard trả `SECRET` trong `/api/status` để hiển thị; ai truy cập được localhost của Máy 1 vốn đã dùng được máy, nên mức đánh đổi này được chấp nhận trong phạm vi đồ án.
7. Bản `.exe` chưa được đóng gói trong môi trường Linux của đồ án; quy trình đã được chuẩn bị sẵn ở mục 4.4.

## Chương 6. Kết luận và hướng phát triển

Đồ án hoàn thành mục tiêu: hai máy tự tìm nhau chỉ bằng một chuỗi `SECRET`, thiết lập đường hầm mã hóa P2P bằng `iroh`, mở cổng SOCKS5 cục bộ trên Máy 1, xác thực khóa hai chiều ở cả hai phía, chặn mọi đích mạng nội bộ phía Máy 2 và cung cấp giao diện điều khiển trực quan trên Máy 1. Mã nguồn chỉ cần một thư viện ngoài duy nhất là `iroh`; phần còn lại dùng module chuẩn Python.

Quá trình rà soát phát hiện và sửa 10 lỗi ở bản chính (trong đó có các lỗi chặn như sai chữ ký `EndpointAddr`, deadlock `Lock`, race khi tắt lúc đang khởi động và lỗ hổng CSRF). Bản gia cố bổ sung thêm 10 hạng mục nâng cấp, nâng độ phủ bộ lọc lên 40/40, nhanh hóa Ed25519 51,5 lần và làm chậm chi phí dò mật khẩu ~48.900 lần. Kiểm thử end-to-end đạt 8/8 kịch bản.

Hướng phát triển:

1. Hỗ trợ `UDP ASSOCIATE` bằng datagram của iroh cho DNS và trò chơi.
2. Thêm hàng đợi giới hạn băng thông theo kết nối, xác thực người dùng cục bộ cho SOCKS5 (phương thức `0x02`).
3. Mã hóa `SECRET` trong cấu hình bằng DPAPI/Keychain, hoặc chuyển sang mô hình khóa công khai kèm danh sách cho phép.
4. Bổ sung kịch bản kiểm thử cắt mạng tự động, đo thông lượng và độ trễ khi qua relay so với kết nối trực tiếp.
5. Đóng gói tự động bằng GitHub Actions cho cả Windows và Linux.
6. Chuyển sang giao diện đồ họa native (Tkinter/WebView) thay vì mở Edge chế độ `--app`.

## Tài liệu tham khảo

1. M. Leech, M. Ganis, Y. Lee, R. Kuris, D. Koblas, L. Jones, *SOCKS Protocol Version 5*, RFC 1928, March 1996.
2. D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang, *High-speed high-security signatures*, Journal of Cryptographic Engineering, 2012 (Ed25519).
3. S. Josefsson, I. Liusvaara, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, RFC 8032, January 2017.
4. J. Iyengar, M. Thomson, *QUIC: A UDP-Based Multiplexed and Secure Transport*, RFC 9000, May 2021.
5. Tài liệu `iroh`: https://docs.iroh.computer — Endpoint, EndpointId, ALPN, discovery, relay.
6. R. Fielding, M. Nottingham, J. Reschke, *HTTP Semantics*, RFC 9110, June 2022 (khái niệm Origin; Fetch Metadata Request Headers của W3C).
7. J. Postel, *Transmission Control Protocol*, RFC 793, September 1981.
8. Y. Rekhter và cộng sự, *Address Allocation for Private Internets*, RFC 1918; RFC 6598 (Shared Address Space / CGNAT); RFC 4193 (Unique Local IPv6 Unicast Addresses); RFC 6890 (Special-Purpose IP Address Registries).
9. C. Huitema, *Teredo: Tunneling IPv6 over UDP through NATs*, RFC 4380, February 2006.
10. Python Software Foundation, *asyncio — Asynchronous I/O*, *ipaddress — IPv4/IPv6 manipulation library*, *http.server — HTTP servers*, *hashlib — Secure hashes and message digests*, Python 3.12 Documentation.

## Phụ lục A. Hướng dẫn cài đặt, đóng gói và sử dụng

1. Cài Python 3.10 trở lên; cài thư viện: `pip install -r requirements.txt`.
2. Đặt `SECRET` giống nhau trong `server.py` (biến `SECRET`) và `client.py` (biến `DEFAULT_SECRET`), hoặc nhập trên Dashboard (lưu vào `client_config.json`). `SECRET` tối thiểu 6 ký tự; nên từ 12 ký tự trở lên theo khuyến nghị của bản gia cố.
3. Máy 2: chạy `python server.py` (hoặc bản `.exe` đã đóng gói, chạy ngầm, tự khởi động cùng Windows bằng tệp `.bat`).
4. Máy 1: chạy `python client.py` hoặc `ProxyMay1.exe`; cửa sổ Dashboard mở tại `http://127.0.0.1:8787`.
5. Bấm **BẬT PROXY NGAY**, chờ vài giây đến khi badge chuyển **ĐANG BẬT** và ô IP thoát hiển thị IP của Máy 2.
6. Cấu hình trình duyệt dùng SOCKS5 `127.0.0.1:1080` (để trống user/password). Kiểm tra nhanh: `curl --socks5-hostname 127.0.0.1:1080 https://api.ipify.org`.
7. Khi cần tắt hẳn: bấm **Thoát hẳn ứng dụng** trên Dashboard (Máy 1) và chạy `2-Tat-Va-Go-Bo.bat` trên Máy 2 nếu muốn gỡ khỏi Startup.

## Phụ lục B. Bản gia cố và ánh xạ tích hợp

| Tệp trong `hardened/` | Thay thế/Gắn vào | Hành vi chính |
|---|---|---|
| `common.py` | Dùng chung cho cả `server.py` và `client.py` | `ed25519_public_key(seed)` tọa độ mở rộng; `derive_credentials(secret, use_scrypt=True)` trả `server_seed`, `client_seed`, `server_pub`, `client_pub`, `alpn` |
| `server.py` | Thay `server.py` ở gốc | Bảng chặn IPv4/IPv6 đầy đủ; `resolve_public_target` ghim IP; `handle_socks5_stream` có semaphore + timeout; `_relay_bidirectional` xử lý half-close; log xoay vòng 2 MB × 3 |
| `client_patch.py` | Vá `client.py` | `apply_csrf_hook(HTML_UI)` chèn meta token + bọc `fetch()`; `make_hardened_handler()` kiểm tra Host/Origin/X-CSRF-Token, giới hạn body 16 KB; `main_safe()` bind cổng trước khi tạo engine; `open_app_window_safe()` |

Lưu ý tương thích: bản gia cố đổi công thức ALPN và khóa chủ, nên **phải cập nhật cả Máy 1 lẫn Máy 2 cùng lúc**. Các bước tích hợp chi tiết ghi trong `hardened/README.md`.

## Phụ lục C. Tái lập kiểm thử và sinh báo cáo

```bash
# 1. Cài môi trường
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# 2. Kiểm thử bản gia cố (không cần Internet)
.venv/bin/python tests/test_hardened.py

# 3. Kiểm thử end-to-end (cần Internet, cổng 8787/1091-1092 rảnh)
.venv/bin/python tests/test_e2e.py

# 4. Sinh 10 hình minh họa (cần matplotlib, numpy)
python3 docs/figs/make_figures.py

# 5. Sinh tệp .docx từ báo cáo Markdown (cần python-docx)
python3 docs/build_docx.py
```
