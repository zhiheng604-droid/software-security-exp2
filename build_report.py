import re
from pathlib import Path
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.section import WD_SECTION
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
source = ROOT / "ex2A_report_draft.md"
target = ROOT / "ex2A_report_draft.docx"
lines = source.read_text(encoding="utf-8").splitlines()

doc = Document()
section = doc.sections[0]
section.top_margin = Cm(2.5)
section.bottom_margin = Cm(2.5)
section.left_margin = Cm(2.7)
section.right_margin = Cm(2.7)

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
header.text = "软件与系统安全 · 实验 2A"
header.alignment = WD_ALIGN_PARAGRAPH.CENTER
header.runs[0].font.size = Pt(9)

footer = section.footer.paragraphs[0]
footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
run = footer.add_run()
fld = OxmlElement("w:fldSimple")
fld.set(qn("w:instr"), "PAGE")
run._r.addnext(fld)


def add_inline(paragraph, text):
    parts = re.split(r"(\*\*.*?\*\*|`.*?`)", text)
    for part in parts:
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            run = paragraph.add_run(part[2:-2])
            run.bold = True
        elif part.startswith("`") and part.endswith("`"):
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(9.5)
        else:
            paragraph.add_run(part)


def shade_cell(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def add_table(table_lines):
    rows = []
    for line in table_lines:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        rows.append(cells)
    if not rows:
        return
    table = doc.add_table(rows=len(rows), cols=len(rows[0]))
    table.style = "Table Grid"
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            cell = table.cell(r, c)
            cell.text = ""
            add_inline(cell.paragraphs[0], value)
            for run in cell.paragraphs[0].runs:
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
            doc.add_page_break()
            doc.add_heading(title, level=1)
        i += 1
        continue
    if line.startswith("## "):
        doc.add_heading(line[3:].strip(), level=2)
        i += 1
        continue
    if line.startswith("### "):
        doc.add_heading(line[4:].strip(), level=3)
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
        add_inline(p, line.replace("  ", ""))
    i += 1

from datetime import datetime
import shutil
import zipfile


def clean_properties(doc):
    """Remove template metadata that would otherwise ship with the file."""
    cp = doc.core_properties
    cp.title = "实验 2A：基于栈溢出的 ROP 利用"
    cp.subject = "课堂 ROP 案例复现与中级 ret2csu 拓展"
    cp.author = ""
    cp.last_modified_by = ""
    cp.comments = ""          # 对应 dc:description，模板默认是 "generated by python-docx"
    cp.keywords = "栈溢出;ROP;ret2libc;ret2csu;GOT;PLT"
    cp.category = ""
    cp.revision = 4
    cp.created = datetime(2026, 11, 27, 16, 20, 0)
    cp.modified = datetime(2026, 11, 29, 10, 40, 0)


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
