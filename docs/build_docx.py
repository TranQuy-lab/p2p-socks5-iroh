"""Chuyển docs/BAO-CAO-LAP-TRINH-MANG.md sang .docx (báo cáo môn Lập trình Mạng hoàn chỉnh).

- Trang bìa, tóm tắt, mục lục (TOC field tự cập nhật trong Word), danh mục từ viết tắt,
  danh mục hình vẽ / bảng biểu.
- Hỗ trợ: tiêu đề nhiều cấp, đoạn văn, danh sách, bảng có tô đầu bảng, khối mã,
  hộp ghi chú (callout), hình ảnh kèm chú thích, công thức căn giữa.
Chạy: python docs/build_docx.py
"""
from __future__ import annotations

from pathlib import Path
import re

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
MD = ROOT / "BAO-CAO-LAP-TRINH-MANG.md"
OUT = ROOT / "BAO-CAO-LAP-TRINH-MANG.docx"

NAVY = RGBColor(0x0F, 0x29, 0x42)
BLUE = RGBColor(0x03, 0x69, 0xA1)
TEAL = RGBColor(0x0F, 0x76, 0x6E)
GRAY = RGBColor(0x47, 0x55, 0x69)
BODY_FONT = "Times New Roman"
MONO_FONT = "Consolas"
INLINE_RE = re.compile(r"(\*\*.+?\*\*|\*[^*\n]+?\*|`[^`\n]+`)")

ABBREVIATIONS = [
    ("ALPN", "Application-Layer Protocol Negotiation — thỏa thuận giao thức tầng ứng dụng trong TLS"),
    ("CGNAT", "Carrier-Grade NAT — NAT cấp nhà mạng, dải 100.64.0.0/10 (RFC 6598)"),
    ("CSRF", "Cross-Site Request Forgery — giả mạo yêu cầu từ trang web khác"),
    ("DNS", "Domain Name System — hệ thống phân giải tên miền"),
    ("Ed25519", "Chữ ký số đường cong Edwards, 32 byte khóa công khai (RFC 8032)"),
    ("E2E", "End-to-End — kiểm thử đầu-cuối"),
    ("FFI", "Foreign Function Interface — cầu nối Python ↔ thư viện Rust của iroh"),
    ("HTTP(S)", "HyperText Transfer Protocol (Secure)"),
    ("KDF", "Key Derivation Function — hàm dẫn xuất khóa"),
    ("NAT", "Network Address Translation — chuyển đổi địa chỉ mạng"),
    ("P2P", "Peer-to-Peer — mạng ngang hàng"),
    ("PCP", "Port Control Protocol (RFC 6887) — dùng dải 192.0.0.0/24"),
    ("Pkarr", "Hệ thống phân giải bản ghi khóa công khai qua DNS của iroh"),
    ("QUIC", "Giao thức vận chuyển hướng kết nối trên UDP, tích hợp TLS 1.3 (RFC 9000)"),
    ("RFC", "Request for Comments — tài liệu chuẩn Internet (IETF)"),
    ("RTT", "Round-Trip Time — thời gian một vòng khứ hồi"),
    ("SIIT", "Stateless IP/ICMP Translation — dải ánh xạ IPv4–IPv6"),
    ("SOCKS5", "Giao thức proxy tầng phiên (tầng 5), RFC 1928"),
    ("SSRF", "Server-Side Request Forgery — giả mạo yêu cầu phía máy chủ"),
    ("TCP / UDP", "Transmission Control Protocol / User Datagram Protocol"),
    ("TLS 1.3", "Transport Layer Security phiên bản 1.3"),
    ("TOCTOU", "Time-Of-Check to Time-Of-Use — lỗi giữa lúc kiểm tra và sử dụng"),
    ("ULA", "Unique Local Address — địa chỉ IPv6 nội bộ fc00::/7 (RFC 4193)"),
]


# ------------------------------------------------------------------ tiện ích OOXML
def set_cell_shading(cell, fill_hex: str):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    tcPr.append(shd)


def set_par_shading(par, fill_hex: str):
    pPr = par._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    pPr.append(shd)


def set_par_border(par, side: str = "bottom", color: str = "0F2942", sz: int = 8, space: int = 4):
    pPr = par._p.get_or_add_pPr()
    pBdr = pPr.find(qn("w:pBdr"))
    if pBdr is None:
        pBdr = OxmlElement("w:pBdr")
        pPr.append(pBdr)
    el = OxmlElement(f"w:{side}")
    el.set(qn("w:val"), "single")
    el.set(qn("w:sz"), str(sz))
    el.set(qn("w:space"), str(space))
    el.set(qn("w:color"), color)
    pBdr.append(el)


def set_table_borders(table, color: str = "CBD5E1", sz: int = 4):
    tbl = table._tbl
    tblPr = tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), str(sz))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        borders.append(el)
    tblPr.append(borders)


def mark_header_row(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    trPr.append(el)


def cant_split(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:cantSplit")
    trPr.append(el)


def _fld_run(par, tag: str, text: str | None = None, size=None, color=None):
    r = par.add_run()
    if tag == "instr":
        el = OxmlElement("w:instrText"); el.set(qn("xml:space"), "preserve"); el.text = text
    elif tag == "text":
        el = OxmlElement("w:t"); el.set(qn("xml:space"), "preserve"); el.text = text
    elif tag == "begin":
        el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), "begin"); el.set(qn("w:dirty"), "true")
    elif tag == "separate":
        el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), "separate")
    else:
        el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), "end")
    r._r.append(el)
    if size:
        r.font.size = Pt(size)
    if color:
        r.font.color.rgb = color
    force_font(r, BODY_FONT)
    return r


def add_field(par, instr: str, placeholder: str = "1", size: int | None = None, color=None):
    _fld_run(par, "begin")
    _fld_run(par, "instr", f" {instr} ")
    _fld_run(par, "separate")
    _fld_run(par, "text", placeholder, size, color)
    _fld_run(par, "end")


def add_toc_field(doc):
    p = doc.add_paragraph()
    _fld_run(p, "begin")
    _fld_run(p, "instr", ' TOC \\o "1-3" \\h \\z \\u ')
    _fld_run(p, "separate")
    _fld_run(p, "text", "Mục lục sẽ được cập nhật tự động khi mở trong Word (nếu chưa hiện: Ctrl+A rồi F9 → Update entire table).", 11, GRAY)
    _fld_run(p, "end")
    return p


AFTER_UPDATE_FIELDS = {
    "hdrShapeDefaults", "footnotePr", "endnotePr", "compat", "docVars", "rsids",
    "mathPr", "uiCompat97To2003", "attachedSchema", "themeFontLang",
    "clrSchemeMapping", "doNotIncludeSubdocsInStats", "doNotAutoCompressPictures",
    "forceUpgrade", "captions", "readModeInkLockDown", "smartTagType",
    "schemaLibrary", "shapeDefaults", "doNotEmbedSmartTags", "decimalSymbol",
    "listSeparator",
}


def set_update_fields_on_open(doc):
    settings = doc.settings.element
    if settings.find(qn("w:updateFields")) is not None:
        return
    uf = OxmlElement("w:updateFields")
    uf.set(qn("w:val"), "true")
    for i, child in enumerate(settings):
        local = child.tag.split("}")[-1]
        if local in AFTER_UPDATE_FIELDS:
            settings.insert(i, uf)
            return
    settings.append(uf)


def force_font(run, name: str):
    run.font.name = name
    rPr = run._r.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.append(rFonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rFonts.set(qn(attr), name)


# ------------------------------------------------------------------ đọc Markdown
def parse_markdown(text: str):
    lines = text.splitlines()
    blocks: list[dict] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        s = line.strip()
        if not s:
            i += 1
            continue
        if s.startswith("```"):
            code = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code.append(lines[i].rstrip("\n"))
                i += 1
            i += 1
            blocks.append({"type": "code", "lines": code})
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", s)
        if m:
            blocks.append({"type": "heading", "level": len(m.group(1)), "text": m.group(2).strip()})
            i += 1
            continue
        m = re.match(r"^!\[(.*?)\]\((.*?)\)\s*$", s)
        if m:
            blocks.append({"type": "image", "caption": m.group(1), "path": m.group(2)})
            i += 1
            continue
        if s.startswith("> "):
            buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip().lstrip(">").strip())
                i += 1
            blocks.append({"type": "callout", "text": " ".join(buf)})
            continue
        if s.startswith("|") and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|?\s*$", lines[i + 1]):
            rows = []
            header = [c.strip() for c in s.strip("|").split("|")]
            i += 2
            while i < n and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            blocks.append({"type": "table", "header": header, "rows": rows})
            continue
        if s.startswith("$$") and s.endswith("$$") and len(s) > 4:
            blocks.append({"type": "formula", "text": s[2:-2].strip()})
            i += 1
            continue
        if s.startswith("- "):
            blocks.append({"type": "bullet", "text": s[2:].strip()})
            i += 1
            continue
        m = re.match(r"^(\d+)\.\s+(.*)$", s)
        if m:
            blocks.append({"type": "number", "text": m.group(2).strip(), "num": m.group(1)})
            i += 1
            continue
        blocks.append({"type": "para", "text": s})
        i += 1
    return blocks


def split_sections(blocks):
    """Tách phần mở đầu (tiêu đề, phụ đề) và các mục lớn bắt đầu bằng heading cấp 2."""
    first_h1 = None
    subtitle = None
    sections: list[dict] = []
    cur = None
    intro: list[dict] = []
    for b in blocks:
        if b["type"] == "heading" and b["level"] == 1 and first_h1 is None:
            first_h1 = b["text"]
            continue
        if b["type"] == "heading" and b["level"] == 2 and subtitle is None and cur is None and first_h1 is not None:
            subtitle = b["text"]
            continue
        if b["type"] == "heading" and b["level"] == 2:
            cur = {"title": b["text"], "blocks": []}
            sections.append(cur)
            continue
        if cur is None:
            intro.append(b)
        else:
            cur["blocks"].append(b)
    return first_h1 or "", subtitle or "", intro, sections


# ------------------------------------------------------------------ ghi nội dung
def add_inline(par, text: str, size: float | None = None, color: RGBColor | None = None,
               bold_all: bool = False, italic_all: bool = False):
    for part in INLINE_RE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            r = par.add_run(part[2:-2]); r.bold = True
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            r = par.add_run(part[1:-1]); force_font(r, MONO_FONT)
            r.font.size = Pt((size or 13) - 2.5)
            r.font.color.rgb = RGBColor(0x0F, 0x3D, 0x5C)
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            r = par.add_run(part[1:-1]); r.italic = True
        else:
            r = par.add_run(part)
        if bold_all:
            r.bold = True
        if italic_all:
            r.italic = True
        if size and not (part.startswith("`") and part.endswith("`")):
            r.font.size = Pt(size)
        if color:
            r.font.color.rgb = color
    return par


def add_body_paragraph(doc, text: str, size: float = 13, style: str | None = None, indent: bool = True):
    p = doc.add_paragraph(style=style) if style else doc.add_paragraph()
    pf = p.paragraph_format
    pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf.space_after = Pt(5)
    pf.line_spacing = 1.35
    if indent:
        pf.first_line_indent = Cm(0.9)
    add_inline(p, text, size=size)
    return p


def add_caption(doc, text: str, keep_with_next: bool = False):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.alignment = WD_ALIGN_PARAGRAPH.CENTER
    pf.space_before = Pt(4)
    pf.space_after = Pt(4)
    pf.keep_with_next = keep_with_next
    add_inline(p, text, size=10.5, color=GRAY, italic_all=True)
    return p


def add_table(doc, header, rows):
    ncols = len(header)
    table = doc.add_table(rows=1 + len(rows), cols=ncols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(table)
    hdr = table.rows[0]
    mark_header_row(hdr)
    cant_split(hdr)
    for j, htxt in enumerate(header):
        cell = hdr.cells[j]
        set_cell_shading(cell, "0F2942")
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(1)
        p.paragraph_format.line_spacing = 1.1
        add_inline(p, htxt, size=10, color=RGBColor(0xFF, 0xFF, 0xFF), bold_all=True)
    for i, row in enumerate(rows):
        r = table.rows[i + 1]
        cant_split(r)
        for j in range(ncols):
            cell = r.cells[j]
            txt = row[j] if j < len(row) else ""
            if i % 2 == 1:
                set_cell_shading(cell, "F1F5F9")
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(1)
            p.paragraph_format.line_spacing = 1.12
            add_inline(p, txt, size=10)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(2)
    spacer.paragraph_format.line_spacing = 0.8
    return table


def add_code_block(doc, lines):
    for idx, ln in enumerate(lines):
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.space_before = Pt(0)
        pf.space_after = Pt(0)
        pf.line_spacing = 1.0
        pf.left_indent = Cm(0.35)
        pf.keep_with_next = idx < len(lines) - 1
        set_par_shading(p, "F6F8FA")
        r = p.add_run(ln if ln else " ")
        force_font(r, MONO_FONT)
        r.font.size = Pt(8.6)
        r.font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)
        t = r._r.find(qn("w:t"))
        if t is not None:
            t.set(qn("xml:space"), "preserve")
    sp = doc.add_paragraph()
    sp.paragraph_format.space_after = Pt(2)
    sp.paragraph_format.line_spacing = 0.8


def add_callout(doc, text):
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = table.rows[0].cells[0]
    set_cell_shading(cell, "E0F2FE")
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    for edge, col, sz in (("left", "0369A1", 24), ("top", "BAE6FD", 4), ("bottom", "BAE6FD", 4), ("right", "BAE6FD", 4)):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single"); el.set(qn("w:sz"), str(sz)); el.set(qn("w:color"), col); el.set(qn("w:space"), "0")
        borders.append(el)
    tcPr.append(borders)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(3)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.line_spacing = 1.25
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    add_inline(p, text, size=10.5, color=RGBColor(0x0C, 0x4A, 0x6E))
    sp = doc.add_paragraph()
    sp.paragraph_format.space_after = Pt(2)
    sp.paragraph_format.line_spacing = 0.8


def add_image(doc, path: Path, caption: str):
    if not path.is_file():
        add_caption(doc, f"[Thiếu hình: {path.name}] {caption}")
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(path), width=Cm(15.8))
    add_caption(doc, caption, keep_with_next=True)


def add_heading(doc, text: str, level: int, page_break: bool = False):
    p = doc.add_heading(level=level)
    pf = p.paragraph_format
    pf.keep_with_next = True
    if page_break:
        pf.page_break_before = True
    if level == 1:
        pf.space_before = Pt(0)
        pf.space_after = Pt(12)
        pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
        set_par_border(p, "bottom", "0F2942", 10, 4)
        add_inline(p, text, size=15.5, color=NAVY, bold_all=True)
    elif level == 2:
        pf.space_before = Pt(12)
        pf.space_after = Pt(5)
        add_inline(p, text, size=13.5, color=BLUE, bold_all=True)
    else:
        pf.space_before = Pt(9)
        pf.space_after = Pt(4)
        add_inline(p, text, size=13, color=TEAL, bold_all=True)
    return p


def render_blocks(doc, blocks, collect_figs=None, collect_tabs=None, img_base: Path = ROOT):
    pending_caption = None
    for b in blocks:
        t = b["type"]
        if t == "heading":
            add_heading(doc, b["text"], 1 if b["level"] <= 2 else min(b["level"] - 1, 4))
            pending_caption = None
        elif t == "para":
            m = re.match(r"^\*\*(Bảng\s+\d+\..*?)\*\*\s*(.*)$", b["text"])
            if m:
                pending_caption = "**" + m.group(1) + "** " + m.group(2) if m.group(2) else "**" + m.group(1) + "**"
                continue
            add_body_paragraph(doc, b["text"])
        elif t == "bullet":
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.line_spacing = 1.3
            add_inline(p, b["text"], size=13)
        elif t == "number":
            p = doc.add_paragraph(style="List Number")
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.line_spacing = 1.3
            add_inline(p, b["text"], size=13)
        elif t == "table":
            if pending_caption:
                if collect_tabs is not None:
                    collect_tabs.append(pending_caption)
                add_caption(doc, pending_caption, keep_with_next=True)
                pending_caption = None
            add_table(doc, b["header"], b["rows"])
        elif t == "code":
            add_code_block(doc, b["lines"])
        elif t == "callout":
            add_callout(doc, b["text"])
        elif t == "image":
            if collect_figs is not None:
                collect_figs.append(b["caption"])
            add_image(doc, img_base / b["path"], b["caption"])
        elif t == "formula":
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(6)
            add_inline(p, b["text"], size=12.5, italic_all=True)


# ------------------------------------------------------------------ trang trí
def add_page_number_footer(section, dark: bool = False):
    p = section.footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Trang ")
    r.font.size = Pt(10); r.font.color.rgb = GRAY; force_font(r, BODY_FONT)
    add_field(p, "PAGE", "1", 10, GRAY)


def build_header(section, text: str):
    p = section.header.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    r = p.add_run(text)
    r.font.size = Pt(9.5); r.font.color.rgb = GRAY; r.italic = True; force_font(r, BODY_FONT)
    set_par_border(p, "bottom", "CBD5E1", 4, 2)


def setup_styles(doc):
    normal = doc.styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(13)
    normal.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)
    rpr = normal.element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts"); rpr.append(rf)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), BODY_FONT)
    normal.paragraph_format.space_after = Pt(5)
    normal.paragraph_format.line_spacing = 1.35
    for name in ("Heading 1", "Heading 2", "Heading 3", "Heading 4", "List Bullet", "List Number"):
        st = doc.styles[name]
        st.font.name = BODY_FONT
        st.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)
        rpr = st.element.get_or_add_rPr()
        rf = rpr.find(qn("w:rFonts"))
        if rf is None:
            rf = OxmlElement("w:rFonts"); rpr.append(rf)
        for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            rf.set(qn(a), BODY_FONT)


def centered(doc, text, size, bold=False, color=NAVY, space_before=0, space_after=6, italic=False, caps=False):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = 1.15
    r = p.add_run(text.upper() if caps else text)
    r.bold = bold
    r.italic = italic
    r.font.size = Pt(size)
    r.font.color.rgb = color
    force_font(r, BODY_FONT)
    return p


def add_cover(doc, title: str, subtitle: str):
    for _ in range(3):
        doc.add_paragraph()
    centered(doc, "TRƯỜNG ĐẠI HỌC [TÊN TRƯỜNG]", 13, bold=True, color=GRAY, space_after=2, caps=True)
    centered(doc, "[KHOA / BỘ MÔN]", 12.5, bold=True, color=GRAY, space_after=26)
    centered(doc, "BÁO CÁO ĐỒ ÁN MÔN HỌC", 16, bold=True, color=NAVY, space_after=4)
    centered(doc, "LẬP TRÌNH MẠNG", 23, bold=True, color=NAVY, space_after=10)
    p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_par_border(p, "bottom", "0369A1", 12, 2)
    centered(doc, "Đề tài", 12, italic=True, color=GRAY, space_before=14, space_after=4)
    centered(doc, subtitle, 16.5, bold=True, color=BLUE, space_after=30)

    info = [
        ("Sinh viên thực hiện", "[Họ và tên]"),
        ("Mã số sinh viên", "[MSSV]"),
        ("Lớp", "[Lớp]"),
        ("Giảng viên hướng dẫn", "[Họ và tên]"),
        ("Học kỳ", "[Học kỳ] – Năm học 2025–2026"),
    ]
    table = doc.add_table(rows=len(info), cols=2)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, (k, v) in enumerate(info):
        a, b = table.rows[i].cells
        pa = a.paragraphs[0]; pa.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        ra = pa.add_run(k + ":"); ra.bold = True; ra.font.size = Pt(12.5); ra.font.color.rgb = GRAY; force_font(ra, BODY_FONT)
        pb = b.paragraphs[0]
        rb = pb.add_run(" " + v); rb.font.size = Pt(12.5); rb.font.color.rgb = NAVY; force_font(rb, BODY_FONT)
    a_widths = (Cm(5.0), Cm(8.0))
    for row in table.rows:
        row.cells[0].width = a_widths[0]
        row.cells[1].width = a_widths[1]
    for _ in range(3):
        doc.add_paragraph()
    centered(doc, "[Địa điểm], tháng [..] năm [..]", 12, italic=True, color=GRAY, space_after=0)


def build():
    md_text = MD.read_text(encoding="utf-8")
    blocks = parse_markdown(md_text)
    title, subtitle, intro, sections = split_sections(blocks)

    doc = Document()
    setup_styles(doc)
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    sec.top_margin = Cm(2.0); sec.bottom_margin = Cm(2.0)
    sec.left_margin = Cm(2.5); sec.right_margin = Cm(2.0)
    sec.header_distance = Cm(1.0); sec.footer_distance = Cm(1.0)
    sec.different_first_page_header_footer = True
    add_page_number_footer(sec)
    build_header(sec, "Báo cáo đồ án Lập trình Mạng — Proxy P2P SOCKS5 qua iroh")
    set_update_fields_on_open(doc)

    # ---- thu thập danh mục hình / bảng từ toàn bộ các mục
    fig_caps: list[str] = []
    tab_caps: list[str] = []
    for s in sections:
        for b in s["blocks"]:
            if b["type"] == "image":
                fig_caps.append(b["caption"])
            elif b["type"] == "para" and re.match(r"^\*\*Bảng\s+\d+\.", b["text"]):
                tab_caps.append(b["text"])

    # ---- 1. Trang bìa
    add_cover(doc, title, subtitle)

    # ---- 2. Tóm tắt
    abstract = next((s for s in sections if s["title"].strip().lower() == "tóm tắt"), None)
    if abstract:
        add_heading(doc, "TÓM TẮT", 1, page_break=True)
        for b in abstract["blocks"]:
            if b["type"] == "para":
                p = add_body_paragraph(doc, b["text"])
                if b["text"].startswith("**Từ khóa:**"):
                    p.paragraph_format.first_line_indent = Cm(0)
                    p.paragraph_format.space_before = Pt(6)
            elif b["type"] == "bullet":
                p = doc.add_paragraph(style="List Bullet"); add_inline(p, b["text"], size=13)
            elif b["type"] == "callout":
                add_callout(doc, b["text"])
            else:
                render_blocks(doc, [b])

    # ---- 3. Mục lục
    add_heading(doc, "MỤC LỤC", 1, page_break=True)
    add_toc_field(doc)

    # ---- 4. Danh mục từ viết tắt
    add_heading(doc, "DANH MỤC TỪ VIẾT TẮT", 1, page_break=True)
    t = doc.add_table(rows=1 + len(ABBREVIATIONS), cols=2)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(t)
    mark_header_row(t.rows[0])
    for j, htxt in enumerate(("Ký hiệu", "Diễn giải")):
        c = t.rows[0].cells[j]; set_cell_shading(c, "0F2942")
        p = c.paragraphs[0]; p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        add_inline(p, htxt, size=10.5, color=RGBColor(0xFF, 0xFF, 0xFF), bold_all=True)
    for i, (ab, desc) in enumerate(ABBREVIATIONS):
        r = t.rows[i + 1]
        if i % 2 == 1:
            for c in r.cells:
                set_cell_shading(c, "F1F5F9")
        pa = r.cells[0].paragraphs[0]; pa.alignment = WD_ALIGN_PARAGRAPH.CENTER
        add_inline(pa, f"**{ab}**", size=10.5)
        add_inline(r.cells[1].paragraphs[0], desc, size=10.5)
    t.columns[0].width = Cm(3.0); t.columns[1].width = Cm(12.5)

    # ---- 5. Danh mục hình vẽ
    add_heading(doc, "DANH MỤC HÌNH VẼ", 1, page_break=True)
    for cap in fig_caps:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.line_spacing = 1.25
        add_inline(p, cap, size=12)

    # ---- 6. Danh mục bảng
    add_heading(doc, "DANH MỤC BẢNG", 1, page_break=True)
    for cap in tab_caps:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.line_spacing = 1.25
        add_inline(p, cap, size=12)

    # ---- 7. Thân báo cáo
    body = [s for s in sections if s["title"].strip().lower() != "tóm tắt"]
    for idx, s in enumerate(body):
        add_heading(doc, s["title"], 1, page_break=True)
        render_blocks(doc, s["blocks"], img_base=ROOT)

    doc.save(OUT)
    # thống kê để kiểm tra
    n_par = len(doc.paragraphs)
    n_tab = len(doc.tables)
    n_pic = len(doc.inline_shapes)
    print(f"Saved {OUT} | sections={len(sections)} figures_listed={len(fig_caps)} tables_listed={len(tab_caps)} "
          f"paragraphs={n_par} tables={n_tab} pictures={n_pic}")


if __name__ == "__main__":
    build()
