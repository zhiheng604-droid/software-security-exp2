import re
from pathlib import Path
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.section import WD_SECTION
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

import argparse

ROOT = Path(__file__).resolve().parent
_ap = argparse.ArgumentParser(description="Build Word report from Markdown.")
_ap.add_argument("--md", default=str(ROOT / "ex2A_report_draft.md"))
_ap.add_argument("--docx", default=str(ROOT / "ex2A_report_draft.docx"))
_ap.add_argument("--header", default="软件与系统安全 · 实验 2A")
_ap.add_argument("--title", default="实验 2A：基于栈溢出的 ROP 利用")
_ap.add_argument("--subject", default="课堂 ROP 案例复现与中级 ret2csu 拓展")
_ap.add_argument("--keywords", default="栈溢出;ROP;ret2libc;ret2csu;GOT;PLT")
ARGS = _ap.parse_args()

source = Path(ARGS.md)
target = Path(ARGS.docx)
lines = source.read_text(encoding="utf-8").splitlines()

doc = Document()
section = doc.sections[0]
section.page_width = Cm(21.0)
section.page_height = Cm(29.7)
section.top_margin = Cm(2.5)
section.bottom_margin = Cm(2.5)
section.left_margin = Cm(2.7)
section.right_margin = Cm(2.7)
CONTENT_WIDTH_CM = 15.6

styles = doc.styles
normal = styles["Normal"]
normal.font.name = "Times New Roman"
normal.font.size = Pt(10.5)
normal._element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")
normal.paragraph_format.line_spacing = 1.5
normal.paragraph_format.space_after = Pt(6)

for name, size in [("Title", 22), ("Heading 1", 16), ("Heading 2", 14), ("Heading 3", 12)]:
    style = styles[name]
    style.font.name = "Arial"
    style.font.size = Pt(size)
    style.font.bold = True
    style.font.color.rgb = RGBColor(0, 0, 0)
    style._element.rPr.rFonts.set(qn("w:eastAsia"), "黑体")

header = section.header.paragraphs[0]
header.text = ARGS.header
header.alignment = WD_ALIGN_PARAGRAPH.CENTER
header.runs[0].font.size = Pt(9)

footer = section.footer.paragraphs[0]
footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
run = footer.add_run()
fld = OxmlElement("w:fldSimple")
fld.set(qn("w:instr"), "PAGE")
run._r.addnext(fld)


INLINE_RE = re.compile(r"(\*\*.*?\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\)|\*[^*\s][^*]*\*)")


def add_inline(paragraph, text, *, bold=False, italic=False):
    parts = INLINE_RE.split(text)
    for part in parts:
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            add_inline(paragraph, part[2:-2], bold=True, italic=italic)
        elif part.startswith("`") and part.endswith("`") and len(part) >= 2:
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(9.5)
            run.bold = bold
            run.italic = italic
        elif part.startswith("[") and "](" in part and part.endswith(")"):
            label = part[1 : part.index("](")]
            add_inline(paragraph, label, bold=bold, italic=italic)
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            add_inline(paragraph, part[1:-1], bold=bold, italic=True)
        else:
            run = paragraph.add_run(part)
            run.bold = bold
            run.italic = italic


def shade_cell(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def _display_len(text: str) -> int:
    plain = re.sub(r"[`*]", "", text)
    return sum(2 if ord(ch) > 127 else 1 for ch in plain)


def _split_table_row(line: str) -> list[str]:
    raw = re.split(r"(?<!\\)\|", line.strip().strip("|"))
    return [cell.replace(r"\|", "|").strip() for cell in raw]


def add_table(table_lines):
    rows = []
    for line in table_lines:
        cells = _split_table_row(line)
        if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        rows.append(cells)
    if not rows:
        return
    num_cols = len(rows[0])
    weights = []
    for c in range(num_cols):
        max_len = max(_display_len(row[c]) if c < len(row) else 6 for row in rows)
        weights.append(max(10, min(42, max_len)))
    total_w = sum(weights)
    col_widths = [Cm(CONTENT_WIDTH_CM * w / total_w) for w in weights]

    table = doc.add_table(rows=len(rows), cols=num_cols)
    table.style = "Table Grid"
    table.autofit = False
    for c in range(num_cols):
        table.columns[c].width = col_widths[c]
    for r, row in enumerate(rows):
        tr_pr = table.rows[r]._tr.get_or_add_trPr()
        tr_pr.append(OxmlElement("w:cantSplit"))
        if r == 0:
            tr_pr.append(OxmlElement("w:tblHeader"))
        for c in range(num_cols):
            value = row[c] if c < len(row) else ""
            cell = table.cell(r, c)
            cell.width = col_widths[c]
            cell.text = ""
            p = cell.paragraphs[0]
            add_inline(p, value, bold=(r == 0))
            if r == 0:
                p.paragraph_format.keep_with_next = True
            for run in p.runs:
                run.font.size = Pt(9)
                if r == 0:
                    run.bold = True
            if r == 0:
                shade_cell(cell, "D9EAF7")
    doc.add_paragraph()


def add_code(code_lines):
    for line in code_lines:
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.5)
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.line_spacing = 1.0
        p_pr = p._p.get_or_add_pPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:fill"), "F2F2F2")
        p_pr.append(shd)
        run = p.add_run(line if line else " ")
        run.font.name = "Consolas"
        run.font.size = Pt(9)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)


first_h1 = True
i = 0
while i < len(lines):
    line = lines[i].rstrip()
    if not line.strip():
        i += 1
        continue
    if line.startswith("```"):
        code = []
        i += 1
        while i < len(lines) and not lines[i].startswith("```"):
            code.append(lines[i])
            i += 1
        i += 1
        add_code(code)
        continue
    if line.startswith("|"):
        table_lines = []
        while i < len(lines) and lines[i].startswith("|"):
            table_lines.append(lines[i])
            i += 1
        add_table(table_lines)
        continue
    if line.startswith("# "):
        title = line[2:].strip()
        if first_h1:
            p = doc.add_paragraph(style="Title")
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(80)
            p.paragraph_format.space_after = Pt(36)
            p.add_run(title)
            first_h1 = False
        else:
            h = doc.add_heading(title, level=1)
            h.paragraph_format.page_break_before = True
            h.paragraph_format.keep_with_next = True
        i += 1
        continue
    if line.startswith("## "):
        doc.add_heading(line[3:].strip(), level=2).paragraph_format.keep_with_next = True
        i += 1
        continue
    if line.startswith("### "):
        doc.add_heading(line[4:].strip(), level=3).paragraph_format.keep_with_next = True
        i += 1
        continue
    if line.startswith("#### "):
        p = doc.add_paragraph()
        p.paragraph_format.keep_with_next = True
        p.paragraph_format.space_before = Pt(6)
        p.paragraph_format.space_after = Pt(2)
        run = p.add_run(line[5:].strip())
        run.bold = True
        run.font.size = Pt(11)
        i += 1
        continue
    if re.match(r"^\d+\. ", line):
        # Literal numbers + hanging indent: Word's "List Number" style keeps
        # counting across sections, which restarts every list at the wrong value.
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.75)
        p.paragraph_format.first_line_indent = Cm(-0.75)
        add_inline(p, line)
        i += 1
        continue
    if re.match(r"^\s{2,}[-*] ", line):
        p = doc.add_paragraph(style="List Bullet")
        p.paragraph_format.left_indent = Cm(1.3)
        add_inline(p, re.sub(r"^\s+[-*]\s+", "", line))
        i += 1
        continue
    if line.startswith("- "):
        p = doc.add_paragraph(style="List Bullet")
        add_inline(p, line[2:])
        i += 1
        continue
    p = doc.add_paragraph()
    if line.startswith("【待插入"):
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(line)
        run.bold = True
        run.font.color.rgb = RGBColor(192, 0, 0)
    else:
        add_inline(p, re.sub(r"  +$", "", line))
    i += 1

from datetime import datetime
import shutil
import zipfile


def clean_properties(doc):
    """Remove template metadata that would otherwise ship with the file."""
    cp = doc.core_properties
    cp.title = ARGS.title
    cp.subject = ARGS.subject
    cp.author = "张之恒"
    cp.last_modified_by = "张之恒"
    cp.comments = ""          # 对应 dc:description，模板默认是 "generated by python-docx"
    cp.keywords = ARGS.keywords
    cp.category = ""
    cp.revision = 6
    cp.created = datetime(2026, 11, 27, 16, 20, 0)
    cp.modified = datetime.now().replace(microsecond=0)


def clean_package(path):
    """Drop the template thumbnail and the ja-JP theme font language."""
    tmp = path.with_name(path.name + ".tmp")
    with zipfile.ZipFile(path) as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            if item.filename == "docProps/thumbnail.jpeg":
                continue
            data = zin.read(item.filename)
            if item.filename in ("_rels/.rels", "[Content_Types].xml"):
                text = data.decode("utf-8")
                text = re.sub(r'<Relationship[^>]*thumbnail[^>]*/>', '', text)
                text = re.sub(r'<Override[^>]*thumbnail[^>]*/>', '', text)
                data = text.encode("utf-8")
            elif item.filename == "word/settings.xml":
                data = data.replace(b'w:eastAsia="ja-JP"', b'w:eastAsia="zh-CN"')
            zout.writestr(item, data)
    shutil.move(tmp, path)


clean_properties(doc)
doc.save(target)
clean_package(target)
print(target)
print("paragraphs=%d tables=%d bytes=%d" % (len(doc.paragraphs), len(doc.tables), target.stat().st_size))
