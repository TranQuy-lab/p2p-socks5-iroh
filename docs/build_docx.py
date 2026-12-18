"""Chuyển docs/BAO-CAO-LAP-TRINH-MANG.md sang .docx (python-docx).

Chạy: python docs/build_docx.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
MD = ROOT / "BAO-CAO-LAP-TRINH-MANG.md"
OUT = ROOT / "BAO-CAO-LAP-TRINH-MANG.docx"

INLINE_RE = re.compile(r"(\*\*.+?\*\*|`[^`]+`)")


def add_runs(par, text: str, base_bold: bool = False):
    for part in INLINE_RE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            r = par.add_run(part[2:-2])
            r.bold = True
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            r = par.add_run(part[1:-1])
            r.font.name = "Consolas"
            r.font.size = Pt(9.5)
        else:
            r = par.add_run(part)
            if base_bold:
                r.bold = True


def add_page_number_footer(section):
    p = section.footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_end)


def build():
    lines = MD.read_text(encoding="utf-8").splitlines()
    doc = Document()

    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    for m in ("top_margin", "bottom_margin", "left_margin", "right_margin"):
        setattr(sec, m, Cm(2.0))
    add_page_number_footer(sec)

    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.15

    i = 0
    para_buf: list[str] = []

    def flush_para():
        if not para_buf:
            return
        p = doc.add_paragraph()
        p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        add_runs(p, " ".join(x.strip() for x in para_buf))
        para_buf.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Code block
        if stripped.startswith("```"):
            flush_para()
            i += 1
            code_lines = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1  # closing fence
            if code_lines:
                p = doc.add_paragraph()
                p.paragraph_format.left_indent = Cm(0.5)
                p.paragraph_format.space_after = Pt(8)
                p.paragraph_format.line_spacing = 1.0
                run = p.add_run("\n".join(code_lines))
                run.font.name = "Consolas"
                run.font.size = Pt(8.5)
                # nền xám nhẹ
                shd = OxmlElement("w:shd")
                shd.set(qn("w:val"), "clear")
                shd.set(qn("w:fill"), "F2F4F7")
                p._p.get_or_add_pPr().append(shd)
            continue

        # Table
        if stripped.startswith("|") and stripped.endswith("|"):
            flush_para()
            table_lines = []
            while i < len(lines) and lines[i].strip().startswith("|") and lines[i].strip().endswith("|"):
                table_lines.append(lines[i].strip())
                i += 1
            rows = []
            for tl in table_lines:
                cells = [c.strip() for c in tl.strip("|").split("|")]
                if all(re.fullmatch(r":?-{2,}:?", c.replace(" ", "")) for c in cells):
                    continue
                rows.append(cells)
            if rows:
                ncols = max(len(r) for r in rows)
                tbl = doc.add_table(rows=len(rows), cols=ncols)
                tbl.style = "Table Grid"
                for ri, row in enumerate(rows):
                    for ci in range(ncols):
                        cell = tbl.cell(ri, ci)
                        cell.text = ""
                        p = cell.paragraphs[0]
                        p.paragraph_format.space_after = Pt(2)
                        txt = row[ci] if ci < len(row) else ""
                        add_runs(p, txt, base_bold=(ri == 0))
                        for r in p.runs:
                            r.font.size = Pt(9.5)
                doc.add_paragraph()
            continue

        if not stripped:
            flush_para()
            i += 1
            continue

        if stripped == "---":
            flush_para()
            i += 1
            continue

        m = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m:
            flush_para()
            level = len(m.group(1))
            text = m.group(2).strip()
            if level == 1 and not doc.paragraphs:
                p = doc.add_paragraph(style="Title")
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                r = p.add_run(text)
                r.font.size = Pt(20)
            elif text.startswith("Đề tài"):
                p = doc.add_paragraph(style="Subtitle")
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                add_runs(p, text)
            else:
                if text.startswith("Chương "):
                    doc.add_page_break()
                style = {1: "Heading 1", 2: "Heading 1", 3: "Heading 2", 4: "Heading 3"}[level]
                p = doc.add_paragraph(style=style)
                add_runs(p, text)
                for r in p.runs:
                    r.font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)
            i += 1
            continue

        # Bullet / numbered list
        mb = re.match(r"^[-*]\s+(.*)$", stripped)
        mn = re.match(r"^\d+\.\s+(.*)$", stripped)
        if mb or mn:
            flush_para()
            p = doc.add_paragraph(style="List Bullet" if mb else "List Number")
            add_runs(p, (mb or mn).group(1))
            p.paragraph_format.space_after = Pt(3)
            i += 1
            continue

        para_buf.append(stripped)
        i += 1

    flush_para()
    doc.save(str(OUT))
    print("Đã tạo:", OUT)


if __name__ == "__main__":
    build()
