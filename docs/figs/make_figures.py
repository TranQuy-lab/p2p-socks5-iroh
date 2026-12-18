"""make_figures.py — Sinh 10 hình minh họa cho báo cáo đồ án (matplotlib, không cần dữ liệu ngoài)."""
from __future__ import annotations

from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle
import numpy as np

plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["axes.unicode_minus"] = False
OUT = Path(__file__).resolve().parent

NAVY, BLUE, TEAL, AMBER, RED = "#0F2942", "#0369A1", "#0F766E", "#B45309", "#B91C1C"
SLATE, MUTED, BORDER = "#334155", "#64748B", "#CBD5E1"
PALETTE = {"navy": NAVY, "blue": BLUE, "teal": TEAL, "amber": AMBER, "red": RED, "slate": SLATE}
FILL = {"navy": "#E2E8F0", "blue": "#E0F2FE", "teal": "#CCFBF1", "amber": "#FEF3C7",
        "red": "#FEE2E2", "slate": "#F1F5F9", "white": "#FFFFFF"}


def fig_ax(w=11.2, h=5.6):
    fig, ax = plt.subplots(figsize=(w, h), dpi=220)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    fig.patch.set_facecolor("white")
    return fig, ax


def title(ax, t, sub=None):
    ax.text(0.5, 0.965, t, ha="center", va="center", fontsize=10.6, fontweight="bold", color=NAVY)
    if sub:
        ax.text(0.5, 0.925, sub, ha="center", va="center", fontsize=7.8, color=MUTED)


def box(ax, x, y, w, h, t, sub="", kind="white", ec=None, lw=1.3, fs=8.2, sfs=6.5, tc=None, z=3):
    ec = ec or (PALETTE.get(kind, NAVY) if kind != "white" else SLATE)
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.006,rounding_size=0.016",
                                fc=FILL.get(kind, "#FFFFFF"), ec=ec, lw=lw, zorder=z))
    tc = tc or (ec if kind != "white" else NAVY)
    if sub:
        ax.text(x + w / 2, y + h * 0.69, t, ha="center", va="center", fontsize=fs,
                fontweight="bold", color=tc, zorder=z + 1)
        ax.text(x + w / 2, y + h * 0.31, sub, ha="center", va="center", fontsize=sfs,
                color=SLATE, zorder=z + 1, linespacing=1.28)
    else:
        ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=fs,
                fontweight="bold", color=tc, zorder=z + 1)


def arrow(ax, x1, y1, x2, y2, color=BLUE, lw=1.4, ls="-", style="-|>", rad=0.0, label="",
          lfs=6.4, lpos=None, z=5):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, color=color, lw=lw, ls=ls,
                                 mutation_scale=11, connectionstyle=f"arc3,rad={rad}", zorder=z))
    if label:
        lx, ly = lpos if lpos else ((x1 + x2) / 2, (y1 + y2) / 2 + 0.014)
        ax.text(lx, ly, label, ha="center", va="center", fontsize=lfs, color=color,
                fontweight="bold", zorder=z + 1,
                bbox=dict(boxstyle="round,pad=0.15", fc="white", ec="none", alpha=0.88))


def save(fig, name):
    fig.savefig(OUT / name, dpi=220, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("saved", name)


# ---------------------------------------------------------------- FIG 1
def fig1():
    fig, ax = fig_ax(11.4, 5.9)
    title(ax, "KIẾN TRÚC TỔNG THỂ HỆ THỐNG P2P SOCKS5 PROXY XUYÊN NAT (QUIC / IROH)",
          "Hai máy chỉ dùng chung chuỗi SECRET — không IP tĩnh, không Port Forwarding, không VPS trung gian")

    ax.add_patch(FancyBboxPatch((0.02, 0.14), 0.265, 0.72, boxstyle="round,pad=0.01,rounding_size=0.02",
                                fc="#F8FAFC", ec=BLUE, lw=1.6, zorder=1))
    ax.text(0.1525, 0.835, "MÁY 1 — CLIENT (CÓ GIAO DIỆN)", ha="center", fontsize=8.8,
            fontweight="bold", color=BLUE)
    box(ax, 0.05, 0.70, 0.215, 0.105, "Trình duyệt / ỨNG DỤNG", "SOCKS5h 127.0.0.1:1080", "slate", fs=7.8, sfs=6.2)
    box(ax, 0.05, 0.545, 0.215, 0.105, "Local Dashboard UI", "ThreadingHTTPServer :8787 (Edge --app=)", "blue", fs=7.8, sfs=6.2)
    box(ax, 0.05, 0.37, 0.215, 0.105, "ClientEngine (asyncio)", "Khóa Ed25519 + open_bi() đa luồng", "teal", fs=7.8, sfs=6.2)
    box(ax, 0.05, 0.175, 0.215, 0.095, "NAT / Firewall A", "Kết nối UDP chiều ra", "amber", fs=7.8, sfs=6.2)
    arrow(ax, 0.1575, 0.545, 0.1575, 0.478, BLUE, style="<|-|>", label="HTTP/Lock", lfs=6.0, lpos=(0.095, 0.512))
    arrow(ax, 0.1575, 0.37, 0.1575, 0.273, TEAL)
    arrow(ax, 0.05, 0.655, 0.032, 0.655, SLATE, ls="--")
    ax.plot([0.032, 0.032], [0.655, 0.425], color=SLATE, lw=1.3, ls="--")
    arrow(ax, 0.032, 0.425, 0.05, 0.425, SLATE, ls="--")
    ax.text(0.028, 0.54, "SOCKS5", rotation=90, ha="center", va="center", fontsize=6.2,
            fontweight="bold", color=SLATE, bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none"))

    # middle
    box(ax, 0.39, 0.675, 0.24, 0.165, "Hạ tầng định vị iroh", "DNS-Pkarr Discovery\nPublicKey → EndpointAddr\nRelay Fallback (Symmetric NAT)", "white", ec="#4338CA", fs=8.4, sfs=6.4, tc="#312E81")
    box(ax, 0.39, 0.30, 0.24, 0.215, "Đường hầm QUIC / TLS 1.3", "UDP Hole Punching xuyên NAT\nALPN ẩn: p2p-socks5/<hash>\nXác thực Ed25519 hai chiều\nĐa stream song song (no HoL)", "teal", lw=2.0, fs=8.5, sfs=6.4)

    # right
    ax.add_patch(FancyBboxPatch((0.71, 0.14), 0.27, 0.72, boxstyle="round,pad=0.01,rounding_size=0.02",
                                fc="#F8FAFC", ec=TEAL, lw=1.6, zorder=1))
    ax.text(0.845, 0.835, "MÁY 2 — SERVER (CHẠY NGẦM)", ha="center", fontsize=8.8,
            fontweight="bold", color=TEAL)
    box(ax, 0.73, 0.695, 0.23, 0.11, "Tường lửa khóa công khai", "remote_id == expected_client_pub", "blue", fs=7.8, sfs=6.2)
    box(ax, 0.73, 0.535, 0.23, 0.11, "Bộ giải mã SOCKS5", "IrohBufReader + CONNECT (0x01)", "white", fs=7.8, sfs=6.2)
    box(ax, 0.73, 0.375, 0.23, 0.11, "Bộ lọc Anti-LAN / SSRF", "Chặn dải đặc biệt + ghim safe_ip", "red", fs=7.8, sfs=6.2)
    box(ax, 0.73, 0.185, 0.23, 0.095, "NAT / Firewall B", "Không cần mở port thủ công", "amber", fs=7.8, sfs=6.2)
    arrow(ax, 0.845, 0.695, 0.845, 0.648, BLUE)
    arrow(ax, 0.845, 0.535, 0.845, 0.488, SLATE)
    arrow(ax, 0.845, 0.375, 0.845, 0.283, RED, ls=":")

    # cross arrows
    arrow(ax, 0.30, 0.43, 0.39, 0.72, "#4338CA", ls="--", label="1. Tra cứu PubKey", lfs=6.1, lpos=(0.335, 0.60))
    arrow(ax, 0.73, 0.76, 0.63, 0.76, "#4338CA", ls="--", label="0. Đăng ký", lfs=6.1, lpos=(0.68, 0.80))
    arrow(ax, 0.27, 0.22, 0.39, 0.33, TEAL, lw=1.9, style="<|-|>")
    arrow(ax, 0.63, 0.33, 0.73, 0.22, TEAL, lw=1.9, style="<|-|>")
    ax.text(0.33, 0.235, "2. UDP/QUIC", ha="center", fontsize=6.3, fontweight="bold", color=TEAL,
            bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.88))
    ax.text(0.68, 0.235, "2. UDP/QUIC", ha="center", fontsize=6.3, fontweight="bold", color=TEAL,
            bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.88))

    # bottom targets
    box(ax, 0.30, 0.035, 0.35, 0.085, "Internet công cộng (IP thoát = IP Máy 2)", "", "white", ec="#15803D", fs=7.4, tc="#14532D")
    box(ax, 0.70, 0.035, 0.27, 0.085, "LAN nội bộ — BỊ CHẶN (REP=0x02)", "", "red", ec=RED, fs=7.0, tc="#991B1B")
    ax.plot([0.73, 0.67, 0.67], [0.375, 0.375, 0.12], color="#15803D", lw=1.6, zorder=5)
    arrow(ax, 0.67, 0.12, 0.65, 0.078, "#15803D", lw=1.6)
    arrow(ax, 0.96, 0.375, 0.985, 0.375, RED, ls=":")
    ax.plot([0.985, 0.985], [0.375, 0.08], color=RED, lw=1.5, ls=":", zorder=5)
    arrow(ax, 0.985, 0.08, 0.97, 0.078, RED, ls=":")
    ax.text(0.982, 0.20, "REP=0x02", rotation=90, ha="center", va="center", fontsize=6.1,
            fontweight="bold", color=RED, bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none"))
    save(fig, "fig1_architecture.png")


# ---------------------------------------------------------------- FIG 2
def fig2():
    fig, ax = fig_ax(11.2, 5.0)
    title(ax, "SO SÁNH MÔ HÌNH HTTP/HTTPS PROXY (TẦNG 7) VÀ SOCKS5 PROXY (TẦNG 5)",
          "Vị trí trên mô hình OSI và phạm vi giao thức được cài đặt trong đồ án")
    panels = [
        (0.04, "HTTP / HTTPS PROXY (TẦNG ỨNG DỤNG — L7)", BLUE, [
            ("Tầng 7 — Ứng dụng (HTTP/HTTPS)", "Đọc/sửa Header, URL, Cookie, CONNECT", "blue"),
            ("Tầng 6–5 — Trình diễn & Phiên (TLS)", "Có thể chấm dứt / kiểm tra TLS", "slate"),
            ("Tầng 4 — Vận chuyển (TCP)", "Chỉ hỗ trợ lưu lượng TCP / Web", "slate"),
            ("Tầng 3 — Mạng (IP)", "Định tuyến gói tin IP", "slate"),
        ], "Hạn chế: không chuyển tiếp tùy ý SSH/DB/TCP thô", RED),
        (0.54, "SOCKS5 PROXY — RFC 1928 (TẦNG PHIÊN — L5)", TEAL, [
            ("Tầng 7 — Ứng dụng (Trong suốt)", "HTTP, HTTPS, SSH, FTP, SMTP, DB...", "teal"),
            ("Tầng 5 — Phiên (SOCKS5 Relay)", "Ống nhị phân thô — KHÔNG giải mã TLS", "teal"),
            ("Tầng 4 — Vận chuyển (TCP / UDP*)", "*Đồ án cài đặt CONNECT (0x01) cho TCP", "amber"),
            ("Tầng 3 — Mạng (IPv4 / IPv6 / Domain)", "ATYP 0x01 (IPv4), 0x03 (DNS), 0x04 (IPv6)", "slate"),
        ], "Ưu điểm: độc lập giao thức ứng dụng, bảo toàn E2E TLS", TEAL),
    ]
    for px, head, hc, rows, foot, fc_col in panels:
        ax.add_patch(FancyBboxPatch((px, 0.07), 0.42, 0.75, boxstyle="round,pad=0.01,rounding_size=0.02",
                                    fc="#F8FAFC", ec=hc, lw=1.5, zorder=1))
        ax.text(px + 0.21, 0.775, head, ha="center", va="center", fontsize=8.3, fontweight="bold", color=hc)
        for i, (t, s, k) in enumerate(rows):
            box(ax, px + 0.03, 0.58 - i * 0.155, 0.36, 0.12, t, s, k, fs=7.4, sfs=6.1)
        ax.text(px + 0.21, 0.105, foot, ha="center", va="center", fontsize=6.7, color=fc_col, style="italic")
    ax.text(0.50, 0.45, "Chuyển sang\nSOCKS5 + QUIC\ntrong đồ án", ha="center", va="center", fontsize=6.6,
            fontweight="bold", color=NAVY,
            bbox=dict(boxstyle="round,pad=0.3", fc="#FEF3C7", ec=AMBER, lw=1.0))
    save(fig, "fig2_http_vs_socks5.png")


# ---------------------------------------------------------------- FIG 3
def fig3():
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11.4, 4.9), dpi=220, gridspec_kw={"width_ratios": [1.08, 1]})
    fig.patch.set_facecolor("white")
    for a in (a1, a2):
        a.set_xlim(0, 1); a.set_ylim(0, 1); a.axis("off")
    fig.suptitle("SO SÁNH HIỆU NĂNG GIAO THỨC VẬN CHUYỂN: TCP + TLS 1.3 VỚI QUIC (IROH)",
                 fontsize=10.4, fontweight="bold", color=NAVY, y=0.985)
    a1.set_title("A. Độ trễ bắt tay khởi tạo (RTT)", fontsize=8.8, fontweight="bold", color=NAVY, pad=6)

    def lifelines(ax, xs, names, ytop=0.80, ybot=0.16):
        for x, n in zip(xs, names):
            ax.plot([x, x], [ybot, ytop], color=SLATE, lw=1.8)
            ax.text(x, ytop + 0.03, n, ha="center", fontsize=6.8, fontweight="bold", color=NAVY)

    # TCP
    a1.text(0.22, 0.90, "TCP + TLS 1.3 (2–3 RTT)", ha="center", fontsize=7.8, fontweight="bold", color=RED)
    lifelines(a1, [0.08, 0.36], ["Client", "Server"], 0.80, 0.18)
    tcp_msgs = [(0.73, 0.65, "SYN"), (0.60, 0.53, "SYN-ACK"), (0.48, 0.41, "ACK + ClientHello"),
                (0.36, 0.29, "ServerHello + Cert"), (0.24, 0.20, "Finished + GET")]
    cols = [RED, RED, BLUE, BLUE, TEAL]
    for (y1, y2, lbl), c in zip(tcp_msgs, cols):
        right = lbl in ("SYN", "ACK + ClientHello", "Finished + GET")
        x1, x2 = (0.08, 0.36) if right else (0.36, 0.08)
        a1.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="->", color=c, lw=1.3))
        a1.text(0.22, (y1 + y2) / 2 + 0.012, lbl, ha="center", fontsize=5.8, color=c, fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.08", fc="white", ec="none", alpha=0.9))
    a1.text(0.22, 0.09, "Hoàn tất TLS 1.3: ~2 RTT\n(TLS 1.2 cổ điển: ~3 RTT)", ha="center", fontsize=6.2,
            color=SLATE, bbox=dict(boxstyle="round,pad=0.2", fc="#FEE2E2", ec=RED, lw=0.7))

    a1.plot([0.50, 0.50], [0.05, 0.92], color=BORDER, ls="--", lw=1)
    # QUIC
    a1.text(0.75, 0.90, "QUIC / TLS 1.3 (1 RTT / 0 RTT)", ha="center", fontsize=7.8, fontweight="bold", color=TEAL)
    lifelines(a1, [0.59, 0.91], ["Máy 1", "Máy 2"], 0.80, 0.18)
    quic_msgs = [(0.73, 0.63, "Initial (ClientHello + ALPN)", 1), (0.60, 0.50, "ServerHello + Key + ACK", -1),
                 (0.47, 0.37, "1-RTT Stream Data", 1), (0.34, 0.24, "1-RTT Response", -1)]
    for y1, y2, lbl, d in quic_msgs:
        c = TEAL if d == 1 else "#15803D"
        x1, x2 = (0.59, 0.91) if d == 1 else (0.91, 0.59)
        a1.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="->", color=c, lw=1.4))
        a1.text(0.75, (y1 + y2) / 2 + 0.014, lbl, ha="center", fontsize=5.8, color=c, fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.08", fc="white", ec="none", alpha=0.9))
    a1.text(0.75, 0.09, "Tích hợp sẵn Transport + TLS 1.3\n(Nối lại phiên: 0-RTT)", ha="center", fontsize=6.2,
            color="#115E59", bbox=dict(boxstyle="round,pad=0.2", fc="#CCFBF1", ec=TEAL, lw=0.7))

    # Panel B
    a2.set_title("B. Head-of-Line Blocking khi mất 1 gói tin", fontsize=8.8, fontweight="bold", color=NAVY, pad=6)
    a2.text(0.02, 0.86, "Đường hầm TCP đơn (TCP-over-TCP): toàn bộ bị nghẽn", fontsize=7.3, fontweight="bold", color=RED)
    cols_tcp = [BLUE, RED, TEAL, BLUE, TEAL, BLUE]
    lbls = ["S1", "MẤT!", "S2", "S1", "S2", "S3"]
    for i, (c, l) in enumerate(zip(cols_tcp, lbls)):
        missing = l == "MẤT!"
        a2.add_patch(FancyBboxPatch((0.04 + i * 0.155, 0.68), 0.12, 0.11, boxstyle="round,pad=0.004,rounding_size=0.012",
                                    fc="#FEE2E2" if missing else c, ec=RED if missing else "white",
                                    lw=1.4 if missing else 0.8, hatch="//" if missing else None))
        a2.text(0.10 + i * 0.155, 0.735, l, ha="center", va="center", fontsize=6.8, fontweight="bold",
                color=RED if missing else "white")
    a2.text(0.30, 0.60, "Các gói S2, S3 phía sau phải CHỜ truyền lại S1!", fontsize=6.9, fontweight="bold", color=RED)
    a2.plot([0.03, 0.97], [0.545, 0.545], color=BORDER, ls="--", lw=1)
    a2.text(0.02, 0.49, "Đường hầm QUIC (iroh): mỗi kết nối là 1 stream độc lập", fontsize=7.3, fontweight="bold", color=TEAL)
    rows = [("Stream 1", [("S1.1", BLUE), ("MẤT!", "miss"), ("CHỜ", "wait"), ("S1.2", BLUE)], 0.33, "Chỉ S1 chờ", AMBER),
            ("Stream 2", [("S2.1", TEAL), ("S2.2", TEAL), ("S2.3", TEAL), ("S2.4", TEAL)], 0.20, "✓ Tiếp tục", "#15803D"),
            ("Stream 3", [("S3.1", "#4338CA"), ("S3.2", "#4338CA"), ("S3.3", "#4338CA"), ("S3.4", "#4338CA")], 0.07, "✓ Tiếp tục", "#15803D")]
    for name, items, y, status, scol in rows:
        a2.text(0.02, y + 0.05, name, va="center", fontsize=6.8, fontweight="bold", color=SLATE)
        for j, (txt, col) in enumerate(items):
            if col == "miss":
                fc, ec, tc, ht = "#FEE2E2", RED, RED, "//"
            elif col == "wait":
                fc, ec, tc, ht = "#FEF3C7", AMBER, AMBER, None
            else:
                fc, ec, tc, ht = col, "white", "white", None
            a2.add_patch(FancyBboxPatch((0.16 + j * 0.16, y), 0.14, 0.085, boxstyle="round,pad=0.004,rounding_size=0.012",
                                        fc=fc, ec=ec, lw=0.9, hatch=ht))
            a2.text(0.23 + j * 0.16, y + 0.042, txt, ha="center", va="center", fontsize=6.3,
                    fontweight="bold", color=tc)
        a2.text(0.83, y + 0.045, status, ha="left", va="center", fontsize=6.4, color=scol, fontweight="bold")
    save(fig, "fig3_quic_vs_tcp.png")


# ---------------------------------------------------------------- FIG 4
def fig4():
    fig, ax = fig_ax(11.2, 4.9)
    title(ax, "QUY TRÌNH DẪN XUẤT KHÓA HAI CHIỀU TỪ CHUỖI SECRET DUY NHẤT",
          "Tách miền băm (Domain Separation) kết hợp Ed25519 thuần Python theo RFC 8032")
    box(ax, 0.025, 0.36, 0.155, 0.26, "SECRET chung", "Ví dụ:\nMatKhauRieng\nCuaToi2026!#@", "amber", lw=1.7, fs=8.2, sfs=6.1)
    rows = [
        (0.64, 'SHA-256("p2p-proxy-server:" + SECRET)', "server_seed (32B)", "Ed25519 → server_pub\n(Địa chỉ P2P Máy 2)", "blue"),
        (0.37, 'SHA-256("p2p-proxy-client:" + SECRET)', "client_seed (32B)", "Ed25519 → client_pub\n(Danh tính xác thực Máy 1)", "teal"),
        (0.10, 'SHA-256("p2p-proxy-alpn:" + SECRET)', "hex[:16] (16 ký tự)", "ALPN ẩn tầng QUIC:\np2p-socks5/<hash>", "amber"),
    ]
    for y, h, seed, out, k in rows:
        box(ax, 0.22, y, 0.24, 0.15, h, "", "white", ec=PALETTE[k], fs=6.4, tc=PALETTE[k])
        box(ax, 0.50, y, 0.17, 0.15, seed, "", k, fs=6.8)
        box(ax, 0.71, y, 0.26, 0.15, out, "", k, fs=7.0)
        arrow(ax, 0.18, 0.49, 0.22, y + 0.075, PALETTE[k])
        arrow(ax, 0.46, y + 0.075, 0.50, y + 0.075, PALETTE[k])
        arrow(ax, 0.67, y + 0.075, 0.71, y + 0.075, PALETTE[k])
    ax.text(0.5, 0.025,
            "Nhận xét bảo mật: ba tiền tố tách miền giúp không bao giờ trùng khóa. Bản gia cố thay SHA-256 đơn vòng (1,24 µs)\n"
            "bằng scrypt(N=16384, r=8, p=1) (~60,64 ms) — chậm hơn ~48.900 lần trước tấn công dò mật khẩu ngoại tuyến.",
            ha="center", va="center", fontsize=6.3, color=SLATE,
            bbox=dict(boxstyle="round,pad=0.3", fc="#F8FAFC", ec=BORDER, lw=0.9))
    save(fig, "fig4_key_derivation.png")


# ---------------------------------------------------------------- FIG 5
def fig5():
    fig, ax = fig_ax(11.4, 6.8)
    ax.text(0.5, 0.972, "SƠ ĐỒ TUẦN TỰ XỬ LÝ MỘT KẾT NỐI SOCKS5 VÀ TCP HALF-CLOSE",
            ha="center", fontsize=10.2, fontweight="bold", color=NAVY)
    actors = [(0.10, "Trình duyệt\n(Máy 1)", SLATE), (0.36, "client.py\n(SOCKS5 + QUIC)", BLUE),
              (0.64, "server.py\n(iroh + Anti-LAN)", TEAL), (0.90, "Web Server\n(Internet)", "#15803D")]
    for x, n, c in actors:
        box(ax, x - 0.085, 0.875, 0.17, 0.062, n, "", "white", ec=c, fs=6.6, tc=c)
        ax.plot([x, x], [0.03, 0.875], color=BORDER, ls="--", lw=1.1, zorder=1)

    phases = [(0.72, 0.13, "#EEF2FF", "PHA 1 — KẾT NỐI & XÁC THỰC HAI CHIỀU"),
              (0.47, 0.24, "#F0FDFA", "PHA 2 — BẮT TAY SOCKS5 & LỌC ANTI-LAN"),
              (0.27, 0.19, "#F0F9FF", "PHA 3 — CHUYỂN TIẾP DỮ LIỆU SONG CÔNG"),
              (0.045, 0.215, "#FFFBEB", "PHA 4 — ĐÓNG MỘT CHIỀU (TCP HALF-CLOSE)")]
    for y, h, fc, lbl in phases:
        ax.add_patch(Rectangle((0.02, y), 0.96, h, fc=fc, ec=BORDER, lw=0.5, alpha=0.6, zorder=0))
        ax.text(0.03, y + h - 0.014, lbl, fontsize=5.9, fontweight="bold", color=SLATE, va="center", zorder=2)

    steps = [
        (0.785, 0.36, 0.64, "1. ep.connect(server_pub, alpn) [QUIC 1-RTT]", "#4338CA"),
        (0.755, 0.36, 0.36, "2. is_allowed_remote(remote_id) → compare_digest()", "#4338CA"),
        (0.675, 0.10, 0.36, "3. SOCKS5 Greeting: 05 01 00", BLUE),
        (0.635, 0.36, 0.64, "4. open_bi() → chuyển nguyên byte Greeting", TEAL),
        (0.595, 0.64, 0.36, "5. Reply NO AUTH: 05 00", TEAL),
        (0.555, 0.10, 0.64, "6. CONNECT ATYP=0x03 (domain:port)", BLUE),
        (0.525, 0.64, 0.64, "7. resolve_public_target() → ghim safe_ip (TOCTOU)", RED),
        (0.415, 0.64, 0.90, "8. open_connection(safe_ip, port)", "#15803D"),
        (0.385, 0.64, 0.10, "9. Reply thành công: 05 00 00 01 00000000 0000", TEAL),
        (0.325, 0.10, 0.90, "10–11. TLS ClientHello / HTTP Request  ↔  HTTP Response (2 tác vụ song song)", BLUE),
        (0.215, 0.10, 0.36, "12. EOF (Browser đóng chiều ghi)", AMBER),
        (0.175, 0.36, 0.64, "13. send.finish() trên QUIC stream", AMBER),
        (0.115, 0.64, 0.90, "14. write_eof() gửi TCP FIN — vẫn giữ chiều đọc phản hồi", AMBER),
    ]
    for y, x1, x2, lbl, c in steps:
        if x1 == x2:
            ax.annotate("", xy=(x1 + 0.012, y - 0.012), xytext=(x1 + 0.012, y + 0.012),
                        arrowprops=dict(arrowstyle="->", color=c, lw=1.1, connectionstyle="arc3,rad=-1.4"))
            ax.text(x1 + 0.026, y, lbl, va="center", ha="left", fontsize=6.1, color=c, fontweight="bold",
                    bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.9))
        else:
            ax.annotate("", xy=(x2, y), xytext=(x1, y), arrowprops=dict(arrowstyle="-|>", color=c, lw=1.25))
            ax.text((x1 + x2) / 2, y + 0.008, lbl, ha="center", va="bottom", fontsize=6.1, color=c,
                    fontweight="bold", bbox=dict(boxstyle="round,pad=0.1", fc="white", ec="none", alpha=0.9))
    save(fig, "fig5_sequence_socks5.png")


# ---------------------------------------------------------------- FIG 6
def fig6():
    fig, (aL, aR) = plt.subplots(1, 2, figsize=(11.4, 5.6), dpi=220, gridspec_kw={"width_ratios": [1.28, 1]})
    fig.patch.set_facecolor("white")
    for a in (aL, aR):
        a.set_xlim(0, 1); a.set_ylim(0, 1); a.axis("off")
    fig.suptitle("CƠ CHẾ PHÒNG CHỐNG SSRF / ANTI-LAN VÀ ĐÁNH GIÁ THỰC NGHIỆM TRÊN 40 ĐỊA CHỈ IP BIÊN",
                 fontsize=10.0, fontweight="bold", color=NAVY, y=0.985)
    aL.set_title("A. Luồng kiểm định Anti-SSRF & ghim IP (TOCTOU)", fontsize=8.4, fontweight="bold", color=NAVY, pad=6)
    box(aL, 0.14, 0.86, 0.70, 0.10, "Đầu vào SOCKS5: host, port", "ATYP 0x01 (IPv4) | 0x03 (Domain) | 0x04 (IPv6)", "blue", fs=7.0, sfs=5.8)
    box(aL, 0.14, 0.69, 0.70, 0.10, "Là địa chỉ IP hay tên miền?", "Thử ipaddress.ip_address(host)", "white", fs=7.0, sfs=5.8)
    box(aL, 0.02, 0.47, 0.43, 0.14, "Nhánh IP trực tiếp", "is_public_ip(host)\nIPv4 / IPv6 / mapped / CGNAT", "white", ec="#4338CA", fs=7.0, sfs=5.8)
    box(aL, 0.53, 0.47, 0.45, 0.14, "Nhánh tên miền (DNS)", "getaddrinfo() → MỌI IP\nChặn nếu ≥1 IP không public", "amber", fs=7.0, sfs=5.8)
    box(aL, 0.09, 0.27, 0.80, 0.11, "Tất cả IP đều hợp lệ (Global)?", "Chặn RFC 1918, CGNAT, PCP, 6to4-relay, SIIT, fec0::/10...", "white", fs=7.0, sfs=5.8)
    box(aL, 0.02, 0.06, 0.44, 0.13, "BỊ CHẶN — REP = 0x02", "Ghi log [CHẶN LAN] host:port\nĐóng stream, không mở socket", "red", fs=7.0, sfs=5.8)
    box(aL, 0.52, 0.06, 0.44, 0.13, "GHIM safe_ip → KẾT NỐI", "open_connection(safe_ip, port)\nKHÔNG phân giải DNS lần 2!", "white", ec="#15803D", fs=7.0, sfs=5.8, tc="#14532D")
    arrow(aL, 0.49, 0.858, 0.49, 0.80, SLATE)
    arrow(aL, 0.38, 0.688, 0.23, 0.614, "#4338CA")
    arrow(aL, 0.60, 0.688, 0.75, 0.614, AMBER)
    arrow(aL, 0.23, 0.468, 0.40, 0.385, "#4338CA")
    arrow(aL, 0.75, 0.468, 0.60, 0.385, AMBER)
    arrow(aL, 0.36, 0.268, 0.24, 0.195, RED, lw=1.4)
    arrow(aL, 0.64, 0.268, 0.74, 0.195, "#15803D", lw=1.4)
    aL.text(0.18, 0.235, "Không (Lọt)", fontsize=6.0, fontweight="bold", color=RED)
    aL.text(0.67, 0.235, "Đúng (An toàn)", fontsize=6.0, fontweight="bold", color="#15803D")

    aR.set_title("B. Kết quả kiểm thử tự động (Python 3.10.16)", fontsize=8.4, fontweight="bold", color=NAVY, pad=6)
    labels = ["Bản gốc\n(server.py)", "Bản gia cố\n(Phụ lục A)"]
    passed = [37, 40]
    failed = [3, 0]
    x = np.arange(2)
    aR.bar(x, passed, 0.46, color=[BLUE, TEAL], edgecolor="white")
    aR.bar(x, failed, 0.46, bottom=passed, color=RED, edgecolor="white")
    for i in range(2):
        aR.text(i, passed[i] / 2, f"{passed[i]}/40\n({passed[i]/40*100:.1f}%)", ha="center", va="center",
                color="white", fontweight="bold", fontsize=8.4)
        if failed[i]:
            aR.text(i, passed[i] + failed[i] / 2, f"{failed[i]} lỗi", ha="center", va="center",
                    color="white", fontweight="bold", fontsize=6.8)
    aR.set_ylim(0, 48)
    aR.set_xticks(x)
    aR.set_xticklabels(labels, fontsize=7.4, fontweight="bold", color=NAVY)
    aR.set_ylabel("Số ca kiểm thử (tổng 40 địa chỉ biên)", fontsize=7.2, color=SLATE)
    aR.grid(axis="y", ls="--", alpha=0.45, color=BORDER)
    aR.set_axisbelow(True)
    aR.spines["top"].set_visible(False); aR.spines["right"].set_visible(False)
    aR.set_facecolor("white")
    aR.text(0.5, -0.17, "3 địa chỉ vượt bộ lọc gốc: 192.0.0.9 (PCP Anycast),\n192.88.99.1 (6to4 Relay cũ) và fec0::1 (Site-local IPv6 cũ).",
            transform=aR.transAxes, ha="center", va="top", fontsize=6.2, color=RED,
            bbox=dict(boxstyle="round,pad=0.25", fc="#FEE2E2", ec="#FECACA", lw=0.8))
    fig.tight_layout(rect=[0, 0.05, 1, 0.95])
    save(fig, "fig6_antissrf_test.png")


# ---------------------------------------------------------------- FIG 7
def fig7():
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11.2, 4.7), dpi=220)
    fig.patch.set_facecolor("white")
    a1.set_facecolor("white"); a2.set_facecolor("white")
    a1.set_title("A. Ed25519 thuần Python (n=200) — Nhanh hơn 51,5×", fontsize=8.6, fontweight="bold", color=NAVY, pad=8)
    metrics = ["Trung bình", "Trung vị", "p95"]
    va = [150.491, 150.338, 157.137]
    ve = [2.924, 2.78, 3.66]
    xm = np.arange(3); bw = 0.34
    a1.bar(xm - bw / 2, va, bw, color=BLUE, edgecolor="white", label="Affine (2 nghịch đảo/bước)")
    a1.bar(xm + bw / 2, ve, bw, color=TEAL, edgecolor="white", label="Tọa độ mở rộng (1 nghịch đảo cuối)")
    for i in range(3):
        a1.text(xm[i] - bw / 2, va[i] + 3, f"{va[i]:.1f}", ha="center", va="bottom", fontsize=6.6, color=BLUE, fontweight="bold")
        a1.text(xm[i] + bw / 2, ve[i] + 3, f"{ve[i]:.2f}", ha="center", va="bottom", fontsize=6.6, color=TEAL, fontweight="bold")
    a1.set_ylim(0, 195)
    a1.set_xticks(xm); a1.set_xticklabels(metrics, fontsize=7.6, fontweight="bold", color=NAVY)
    a1.set_ylabel("Thời gian sinh 1 khóa công khai (ms)", fontsize=7.4, color=SLATE)
    a1.grid(axis="y", ls="--", alpha=0.4, color=BORDER); a1.set_axisbelow(True)
    a1.spines["top"].set_visible(False); a1.spines["right"].set_visible(False)
    a1.legend(loc="upper right", fontsize=6.2, frameon=True, facecolor="white", edgecolor=BORDER)

    a2.set_title("B. Tốc độ thử dò mật khẩu ngoại tuyến", fontsize=8.6, fontweight="bold", color=NAVY, pad=8)
    gps = [1_000_000.0 / 1.24, 1000.0 / 60.64]
    bars = a2.bar(["SHA-256\n(1 vòng)", "scrypt\n(N=16384,r=8,p=1)"], gps, width=0.42, color=[RED, TEAL], edgecolor="white")
    a2.set_yscale("log"); a2.set_ylim(1, 1e7)
    a2.set_ylabel("Số lần thử / giây (thang log, 1 CPU)", fontsize=7.4, color=SLATE)
    a2.grid(axis="y", which="both", ls="--", alpha=0.35, color=BORDER); a2.set_axisbelow(True)
    a2.spines["top"].set_visible(False); a2.spines["right"].set_visible(False)
    a2.tick_params(axis="x", labelsize=7.2)
    for b, v, t in zip(bars, gps, ["1,24 µs/lần\n(~806.452/giây)", "60,64 ms/lần\n(~16,5/giây)"]):
        a2.text(b.get_x() + b.get_width() / 2, v * 1.5, t, ha="center", va="bottom", fontsize=6.6,
                fontweight="bold", color=SLATE)
    a2.text(0.73, 0.40, "Kháng dò mạnh hơn\n~48.900 lần", transform=a2.transAxes, ha="center", va="center",
            fontsize=6.8, fontweight="bold", color="#115E59",
            bbox=dict(boxstyle="round,pad=0.3", fc="#CCFBF1", ec=TEAL, lw=0.9))
    fig.suptitle("KẾT QUẢ ĐO LƯỜNG HIỆU NĂNG MẬT MÃ THỰC TẾ (PYTHON 3.10.16)",
                 fontsize=10.0, fontweight="bold", color=NAVY, y=0.985)
    fig.tight_layout(rect=[0, 0, 1, 0.93])
    save(fig, "fig7_ed25519_kdf_bench.png")


# ---------------------------------------------------------------- FIG 8
def fig8():
    fig, ax = fig_ax(11.2, 5.2)
    title(ax, "KIẾN TRÚC ĐA MÔ HÌNH TRONG CLIENT.PY (THREADING + ASYNCIO + EDGE)",
          "Kết hợp giao diện web cục bộ không framework với vòng lặp sự kiện mạng bất đồng bộ tốc độ cao")
    ax.add_patch(FancyBboxPatch((0.02, 0.12), 0.28, 0.72, boxstyle="round,pad=0.01,rounding_size=0.02",
                                fc="#F8FAFC", ec=BLUE, lw=1.5, zorder=1))
    ax.text(0.16, 0.80, "LUỒNG CHÍNH (MAIN THREAD)", ha="center", fontsize=7.6, fontweight="bold", color=BLUE)
    box(ax, 0.04, 0.64, 0.24, 0.11, "Microsoft Edge (--app=)", "Cửa sổ 540×780\npolling /api/status 1,5s", "white", fs=7.0, sfs=5.9)
    box(ax, 0.04, 0.45, 0.24, 0.12, "ThreadingHTTPServer", "127.0.0.1:8787\nKiểm tra Host / Origin / CSRF", "blue", fs=7.0, sfs=5.9)
    box(ax, 0.04, 0.21, 0.24, 0.15, "REST Endpoints", "GET / , /api/status\nPOST /api/start, /stop\n/api/refresh-ip, /quit", "white", fs=6.9, sfs=5.6)
    arrow(ax, 0.16, 0.57, 0.16, 0.642, SLATE, style="<|-|>")
    arrow(ax, 0.16, 0.36, 0.16, 0.447, BLUE, style="<|-|>")

    box(ax, 0.38, 0.48, 0.24, 0.22, "Vùng nhớ chia sẻ (self.state)", "Bảo vệ bằng threading.Lock()\nstatus, secret, port, IP gốc,\nproxyIpv4/v6, conns, RX/TX, logs", "amber", fs=7.4, sfs=5.9)
    box(ax, 0.38, 0.18, 0.24, 0.18, "Cầu nối điều khiển", "asyncio.run_coroutine_\nthreadsafe(coro, self.loop)\n+ call_soon_threadsafe()", "white", ec="#4338CA", fs=7.2, sfs=5.8, tc="#312E81")

    ax.add_patch(FancyBboxPatch((0.70, 0.12), 0.28, 0.72, boxstyle="round,pad=0.01,rounding_size=0.02",
                                fc="#F8FAFC", ec=TEAL, lw=1.5, zorder=1))
    ax.text(0.84, 0.80, "LUỒNG NỀN (ASYNCIO LOOP)", ha="center", fontsize=7.6, fontweight="bold", color=TEAL)
    box(ax, 0.72, 0.62, 0.24, 0.13, "asyncio.start_server", "SOCKS5 127.0.0.1:1080\nmỗi kết nối → 1 Task", "teal", fs=7.0, sfs=5.9)
    box(ax, 0.72, 0.42, 0.24, 0.13, "iroh FFI Event Loop", "uniffi_set_event_loop()\nEndpoint QUIC & open_bi()", "white", ec=TEAL, fs=7.0, sfs=5.9)
    box(ax, 0.72, 0.21, 0.24, 0.13, "Worker thread kiểm tra IP", "api.ipify.org trực tiếp\nvà qua SOCKS5 TLS", "slate", fs=6.9, sfs=5.8)
    arrow(ax, 0.84, 0.56, 0.84, 0.617, TEAL, style="<|-|>")
    arrow(ax, 0.62, 0.59, 0.70, 0.67, "#4338CA")
    arrow(ax, 0.62, 0.30, 0.70, 0.50, "#4338CA")
    arrow(ax, 0.70, 0.26, 0.62, 0.33, SLATE, ls="--", style="<|-|>")
    ax.text(0.50, 0.06, "Ưu điểm: tách UI HTTP blocking khỏi luồng I/O mạng asyncio — giao diện phản hồi mượt khi nhiều tab mở đồng thời.",
            ha="center", va="center", fontsize=6.6, color=SLATE,
            bbox=dict(boxstyle="round,pad=0.25", fc="#F8FAFC", ec=BORDER, lw=0.8))
    save(fig, "fig8_multimodel_client.png")


# ---------------------------------------------------------------- FIG 9
def fig9():
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11.2, 4.5), dpi=220)
    fig.patch.set_facecolor("white")
    for a in (a1, a2):
        a.set_xlim(0, 1); a.set_ylim(0, 1); a.axis("off")
    fig.suptitle("CƠ CHẾ QUẢN LÝ TRẠNG THÁI VÀ KHẢ NĂNG TỰ HỒI PHỤC KẾT NỐI",
                 fontsize=10.2, fontweight="bold", color=NAVY, y=0.985)
    a1.set_title("A. Máy trạng thái ClientEngine (client.py)", fontsize=8.4, fontweight="bold", color=NAVY, pad=6)
    box(a1, 0.04, 0.58, 0.28, 0.22, "STOPPED", "UI mở, cho phép sửa\nSECRET & Port", "slate", lw=1.6, fs=8.4, sfs=6.0)
    box(a1, 0.68, 0.58, 0.28, 0.22, "STARTING", "Khoá input, dò tìm\n& nối QUIC Máy 2", "amber", lw=1.6, fs=8.4, sfs=6.0)
    box(a1, 0.68, 0.10, 0.28, 0.22, "RUNNING", "Mở 127.0.0.1:1080\ncập nhật IP & RX/TX", "teal", lw=1.8, fs=8.4, sfs=6.0)
    box(a1, 0.04, 0.10, 0.28, 0.22, "STOPPING", "Huỷ task, đóng\nsocket & endpoint", "red", lw=1.6, fs=8.4, sfs=6.0)
    arrow(a1, 0.325, 0.69, 0.675, 0.69, TEAL)
    a1.text(0.50, 0.735, "POST /api/start", ha="center", fontsize=6.2, fontweight="bold", color=TEAL)
    arrow(a1, 0.675, 0.64, 0.325, 0.64, RED, ls="--")
    a1.text(0.50, 0.595, "Lỗi kết nối / timeout", ha="center", fontsize=6.0, fontweight="bold", color=RED)
    arrow(a1, 0.82, 0.325, 0.82, 0.575, "#15803D")
    a1.text(0.91, 0.45, "Nối thông\nQUIC OK", ha="center", fontsize=6.0, fontweight="bold", color="#15803D")
    arrow(a1, 0.675, 0.21, 0.325, 0.21, AMBER)
    a1.text(0.50, 0.255, "POST /api/stop hoặc /quit", ha="center", fontsize=6.0, fontweight="bold", color=AMBER)
    arrow(a1, 0.18, 0.325, 0.18, 0.575, SLATE)
    a1.text(0.09, 0.45, "Dọn sạch\ntài nguyên", ha="center", fontsize=6.0, fontweight="bold", color=SLATE)

    a2.set_title("B. Vòng lặp tự hồi phục Server (server.py)", fontsize=8.4, fontweight="bold", color=NAVY, pad=6)
    box(a2, 0.20, 0.78, 0.62, 0.14, "Khởi tạo Endpoint Ed25519", "bind_endpoint_with_seed(server_seed, [alpn])", "blue", fs=7.4, sfs=5.9)
    box(a2, 0.20, 0.55, 0.62, 0.14, "Chờ trực tuyến ep.online()", "Timeout 12s — đăng ký Pkarr/DNS", "white", ec="#4338CA", fs=7.4, sfs=5.9)
    box(a2, 0.20, 0.31, 0.62, 0.16, "Lắng nghe accept_next()", "Mỗi kết nối → handle_incoming()\nKiểm tra tường lửa khóa công khai", "teal", fs=7.4, sfs=5.9)
    box(a2, 0.20, 0.07, 0.62, 0.15, "Ngoại lệ / mất mạng / đóng EP", "Huỷ toàn bộ task, đóng endpoint, sleep(10s)", "red", fs=7.2, sfs=5.9)
    arrow(a2, 0.51, 0.778, 0.51, 0.693, BLUE)
    arrow(a2, 0.51, 0.548, 0.51, 0.474, "#4338CA")
    arrow(a2, 0.51, 0.308, 0.51, 0.223, RED)
    a2.plot([0.195, 0.06, 0.06], [0.145, 0.145, 0.85], color=AMBER, lw=1.7, zorder=5)
    arrow(a2, 0.06, 0.85, 0.195, 0.85, AMBER, lw=1.7)
    a2.text(0.03, 0.50, "Tự thử lại sau 10s", rotation=90, ha="center", va="center",
            fontsize=6.4, fontweight="bold", color=AMBER)
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    save(fig, "fig9_state_selfheal.png")


# ---------------------------------------------------------------- FIG 10
def fig10():
    fig, (aL, aR) = plt.subplots(1, 2, figsize=(11.0, 5.9), dpi=220, gridspec_kw={"width_ratios": [1.02, 1]})
    fig.patch.set_facecolor("white")
    for a in (aL, aR):
        a.set_xlim(0, 1); a.set_ylim(0, 1); a.axis("off")
    fig.suptitle("MINH HỌA GIAO DIỆN LOCAL DASHBOARD (CLIENT.PY) VÀ CẢI TIẾN BẢO MẬT",
                 fontsize=9.9, fontweight="bold", color=NAVY, y=0.985)
    aL.set_title("Bố cục giao diện chuẩn (sau khi sửa CSS: * { ... })", fontsize=8.0, fontweight="bold", color=TEAL, pad=6)
    aL.add_patch(FancyBboxPatch((0.05, 0.03), 0.90, 0.92, boxstyle="round,pad=0.01,rounding_size=0.025",
                                fc="#0F172A", ec="#334155", lw=1.8))
    aL.text(0.10, 0.905, "Proxy P2P Client (Máy 1)", fontsize=7.6, fontweight="bold", color="#F8FAFC")
    aL.add_patch(FancyBboxPatch((0.69, 0.888), 0.22, 0.038, boxstyle="round,pad=0.003,rounding_size=0.015",
                                fc="#14532D", ec="#16A34A", lw=0.7))
    aL.text(0.80, 0.907, "ĐANG BẬT", ha="center", va="center", fontsize=5.6, fontweight="bold", color="#86EFAC")
    aL.add_patch(FancyBboxPatch((0.09, 0.785), 0.82, 0.075, boxstyle="round,pad=0.004,rounding_size=0.014", fc="#EF4444"))
    aL.text(0.50, 0.822, "TẮT PROXY NGAY", ha="center", va="center", fontsize=7.4, fontweight="bold", color="white")

    aL.add_patch(FancyBboxPatch((0.09, 0.605), 0.82, 0.15, boxstyle="round,pad=0.004,rounding_size=0.014",
                                fc="#1E293B", ec="#334155", lw=0.9))
    aL.text(0.12, 0.725, "ĐỊA CHỈ IP ĐANG ĐI RA NGOÀI (QUA MÁY 2)", fontsize=5.0, color="#94A3B8", fontweight="bold")
    aL.text(0.12, 0.682, "<IP công cộng Máy 2>", fontsize=8.4, color="#38BDF8", fontweight="bold", family="DejaVu Sans Mono")
    aL.text(0.12, 0.640, "IP gốc Máy 1: <IP công cộng Máy 1>", fontsize=5.4, color="#94A3B8")
    aL.add_patch(FancyBboxPatch((0.72, 0.655), 0.165, 0.045, boxstyle="round,pad=0.003,rounding_size=0.01",
                                fc="#334155", ec="#475569", lw=0.6))
    aL.text(0.8025, 0.677, "Cập nhật IP", ha="center", va="center", fontsize=5.2, color="#F1F5F9", fontweight="bold")

    aL.add_patch(FancyBboxPatch((0.09, 0.48), 0.82, 0.095, boxstyle="round,pad=0.004,rounding_size=0.014",
                                fc="#1E293B", ec="#334155", lw=0.9))
    aL.text(0.12, 0.548, "MẬT KHẨU CHUNG (SECRET)", fontsize=5.0, color="#94A3B8")
    aL.add_patch(FancyBboxPatch((0.115, 0.495), 0.53, 0.036, boxstyle="round,pad=0.002,rounding_size=0.008",
                                fc="#0F172A", ec="#334155", lw=0.7))
    aL.text(0.13, 0.513, "••••••••••••••••••", fontsize=6.4, color="#94A3B8", va="center")
    aL.text(0.675, 0.548, "CỔNG SOCKS5", fontsize=5.0, color="#94A3B8")
    aL.add_patch(FancyBboxPatch((0.67, 0.495), 0.215, 0.036, boxstyle="round,pad=0.002,rounding_size=0.008",
                                fc="#0F172A", ec="#334155", lw=0.7))
    aL.text(0.7775, 0.513, "1080", fontsize=6.0, color="#94A3B8", ha="center", va="center")

    aL.add_patch(FancyBboxPatch((0.09, 0.395), 0.82, 0.06, boxstyle="round,pad=0.004,rounding_size=0.012",
                                fc="#0C4A6E", ec="#0284C7", lw=0.8))
    aL.text(0.115, 0.425, "SOCKS5 trình duyệt: 127.0.0.1:1080", fontsize=5.7, color="#E0F2FE", va="center", fontweight="bold")
    aL.add_patch(FancyBboxPatch((0.755, 0.408), 0.135, 0.032, boxstyle="round,pad=0.003,rounding_size=0.008",
                                fc="#334155", ec="#475569", lw=0.5))
    aL.text(0.8225, 0.424, "Sao chép", ha="center", va="center", fontsize=5.2, color="#F1F5F9")

    aL.add_patch(FancyBboxPatch((0.09, 0.275), 0.39, 0.095, boxstyle="round,pad=0.004,rounding_size=0.012",
                                fc="#1E293B", ec="#334155", lw=0.8))
    aL.text(0.12, 0.345, "KẾT NỐI ĐANG MỞ", fontsize=5.0, color="#94A3B8")
    aL.text(0.12, 0.303, "<N>", fontsize=9.2, color="#F8FAFC", fontweight="bold", family="DejaVu Sans Mono")
    aL.add_patch(FancyBboxPatch((0.52, 0.275), 0.39, 0.095, boxstyle="round,pad=0.004,rounding_size=0.012",
                                fc="#1E293B", ec="#334155", lw=0.8))
    aL.text(0.55, 0.345, "DUNG LƯỢNG ĐÃ TRUYỀN", fontsize=5.0, color="#94A3B8")
    aL.text(0.55, 0.303, "<RX + TX>", fontsize=8.0, color="#F8FAFC", fontweight="bold", family="DejaVu Sans Mono")

    aL.add_patch(FancyBboxPatch((0.09, 0.10), 0.82, 0.15, boxstyle="round,pad=0.004,rounding_size=0.012",
                                fc="#1E293B", ec="#334155", lw=0.8))
    aL.text(0.12, 0.228, "NHẬT KÝ HOẠT ĐỘNG TRỰC TIẾP", fontsize=5.0, color="#94A3B8", fontweight="bold")
    aL.add_patch(FancyBboxPatch((0.115, 0.118), 0.77, 0.095, boxstyle="round,pad=0.002,rounding_size=0.008",
                                fc="#0F172A", ec="#334155", lw=0.6))
    aL.text(0.13, 0.195, "[HH:MM:SS] Đã nối thông Máy 2! SOCKS5 mở :1080", fontsize=5.0, color="#86EFAC")
    aL.text(0.13, 0.168, "[HH:MM:SS] Đang dò tìm Máy 2 qua mạng P2P...", fontsize=5.0, color="#93C5FD")
    aL.text(0.13, 0.141, "[HH:MM:SS] Ứng dụng đã sẵn sàng.", fontsize=5.0, color="#93C5FD")
    aL.text(0.095, 0.062, "Đóng cửa sổ vẫn giữ trạng thái hiện tại", fontsize=5.0, color="#64748B")
    aL.add_patch(FancyBboxPatch((0.66, 0.043), 0.25, 0.035, boxstyle="round,pad=0.003,rounding_size=0.008",
                                fc="none", ec="#7F1D1D", lw=0.8))
    aL.text(0.785, 0.0605, "Thoát hẳn ứng dụng", ha="center", va="center", fontsize=5.0, color="#FCA5A5")

    aR.set_title("Các phát hiện & nâng cấp quan trọng trên UI", fontsize=8.0, fontweight="bold", color=NAVY, pad=6)
    cards = [
        ("1. Lỗi cú pháp CSS khi sao chép Markdown",
         "Mã gốc:  - { box-sizing: border-box; ... }\nKý tự '*' bị chuyển thành dấu gạch đầu dòng '-'.\nSửa thành:  * { box-sizing: border-box; ... }", "red"),
        ("2. Chống CSRF cho API nội bộ (/api/*)",
         "Bản gốc chỉ kiểm tra Host header.\nBản vá: token ngẫu nhiên (X-CSRF-Token) + kiểm tra Origin\nqua hmac.compare_digest() + giới hạn body 16 KB.", "amber"),
        ("3. Thoát ký tự XSS & ngắt chữ tiếng Việt",
         "escapeHtml() cần thoát cả \" và '.\n.log-row đổi word-break: break-all\n→ overflow-wrap: anywhere.", "blue"),
        ("4. Vòng đời khởi tạo cổng an toàn (main())",
         "Mã gốc tạo ClientEngine() trước khi bind cổng 8787\n→ rò rỉ thread asyncio nếu mở app lần 2.\nBản vá: bind ThreadingHTTPServer thành công rồi mới tạo.", "teal"),
    ]
    y = 0.775
    for t, body, k in cards:
        aR.add_patch(FancyBboxPatch((0.02, y), 0.96, 0.195, boxstyle="round,pad=0.006,rounding_size=0.016",
                                    fc=FILL[k], ec=PALETTE[k], lw=1.0))
        aR.text(0.05, y + 0.157, t, fontsize=6.9, fontweight="bold", color=NAVY, va="center")
        aR.text(0.05, y + 0.072, body, fontsize=5.9, color=SLATE, va="center", linespacing=1.35)
        y -= 0.225
    aR.text(0.5, 0.025, "Ghi chú: giao diện mở trên nhân Edge (--app=); các ký hiệu <...> là giá trị động lúc chạy.",
            ha="center", fontsize=5.9, color=MUTED, style="italic")
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    save(fig, "fig10_dashboard_ui.png")


if __name__ == "__main__":
    for fn in (fig1, fig2, fig3, fig4, fig5, fig6, fig7, fig8, fig9, fig10):
        fn()
    print("Done: 10 figures ->", OUT)
