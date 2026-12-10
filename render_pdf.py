#!/usr/bin/env python3
"""Render structured Markdown lab reports to A4 PDF via headless Google Chrome.

Provides deterministic typography, CSS Paged Media headers/footers/page numbers,
table header repetition, row non-splitting, and clean code/list styling without
relying on GUI Microsoft Word AppleEvent dialogs.
"""

from __future__ import annotations

import argparse
import html
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

CHROME_BIN = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


def format_inline(text: str) -> str:
    tokens: list[str] = []

    def stash_code(m: re.Match[str]) -> str:
        tokens.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00{len(tokens) - 1}\x00"

    def stash_link(m: re.Match[str]) -> str:
        tokens.append(html.escape(m.group(1)))
        return f"\x00{len(tokens) - 1}\x00"

    escaped = re.sub(r"`([^`]+)`", stash_code, text)
    escaped = re.sub(r"\[([^\]]+)\]\([^)]+\)", stash_link, escaped)
    escaped = html.escape(escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"\*([^*\s][^*]*)\*", r"<em>\1</em>", escaped)
    for idx, tok in enumerate(tokens):
        escaped = escaped.replace(f"\x00{idx}\x00", tok)
    return escaped


def md_to_html(md_text: str, *, header: str, title: str) -> str:
    lines = md_text.splitlines()
    out: list[str] = []
    i = 0
    in_meta = False

    def close_meta() -> None:
        nonlocal in_meta
        if in_meta:
            out.append("</div>")
            in_meta = False

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            close_meta()
            i += 1
            continue

        if stripped.startswith("```"):
            close_meta()
            lang = html.escape(stripped[3:].strip())
            code_lines: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            cls = f' class="lang-{lang}"' if lang else ""
            out.append(f"<pre><code{cls}>{html.escape(chr(10).join(code_lines))}</code></pre>")
            continue

        if line.startswith("|"):
            close_meta()
            tbl_lines: list[str] = []
            while i < len(lines) and lines[i].startswith("|"):
                tbl_lines.append(lines[i])
                i += 1
            rows: list[list[str]] = []
            for tl in tbl_lines:
                raw_cells = re.split(r"(?<!\\)\|", tl.strip().strip("|"))
                cells = [c.replace(r"\|", "|").strip() for c in raw_cells]
                if all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
                    continue
                rows.append(cells)
            if rows:
                out.append("<table><thead><tr>")
                for c in rows[0]:
                    out.append(f"<th>{format_inline(c)}</th>")
                out.append("</tr></thead><tbody>")
                for row in rows[1:]:
                    out.append("<tr>")
                    for c in row:
                        out.append(f"<td>{format_inline(c)}</td>")
                    out.append("</tr>")
                out.append("</tbody></table>")
            continue

        if stripped.startswith("- "):
            close_meta()
            is_sub = len(line) - len(line.lstrip()) >= 2
            cls = ' class="sub-list"' if is_sub else ""
            out.append(f"<ul{cls}>")
            while i < len(lines) and lines[i].strip().startswith("- "):
                out.append(f"<li>{format_inline(lines[i].strip()[2:].strip())}</li>")
                i += 1
            out.append("</ul>")
            continue

        m_ol = re.match(r"^(\d+)\.\s+", stripped)
        if m_ol:
            close_meta()
            start_val = int(m_ol.group(1))
            start_attr = f' start="{start_val}"' if start_val != 1 else ""
            out.append(f"<ol{start_attr}>")
            while i < len(lines) and re.match(r"^\d+\.\s+", lines[i].strip()):
                cur = re.match(r"^(\d+)\.\s+(.*)$", lines[i].strip())
                val = int(cur.group(1))
                out.append(f'<li value="{val}">{format_inline(cur.group(2))}</li>')
                i += 1
            out.append("</ol>")
            continue

        if line.startswith("# "):
            close_meta()
            heading = line[2:].strip()
            if i == 0:
                out.append(f'<h1 class="doc-title">{format_inline(heading)}</h1>')
            else:
                out.append(f"<h1>{format_inline(heading)}</h1>")
            i += 1
            continue

        if line.startswith("## "):
            close_meta()
            out.append(f"<h2>{format_inline(line[3:].strip())}</h2>")
            i += 1
            continue

        if line.startswith("### "):
            close_meta()
            out.append(f"<h3>{format_inline(line[4:].strip())}</h3>")
            i += 1
            continue

        if line.startswith("#### "):
            close_meta()
            out.append(f"<h4>{format_inline(line[5:].strip())}</h4>")
            i += 1
            continue

        if i < 12 and line.startswith("**") and "：" in line:
            if not in_meta:
                out.append('<div class="meta-box">')
                in_meta = True
            clean_line = re.sub(r"  +$", "", line)
            out.append(f'<div class="meta-line">{format_inline(clean_line)}</div>')
            i += 1
            continue

        close_meta()
        para = re.sub(r"  +$", "", line)
        out.append(f"<p>{format_inline(para)}</p>")
        i += 1

    close_meta()
    body = "\n".join(out)
    safe_header = html.escape(header)
    safe_title = html.escape(title)
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{safe_title}</title>
<style>
  @page {{
    size: A4;
    margin: 19mm 17mm 19mm 17mm;
    @top-center {{
      content: "{safe_header}";
      font-family: "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      font-size: 8.5pt;
      color: #64748b;
    }}
    @bottom-center {{
      content: "第 " counter(page) " 页 / 共 " counter(pages) " 页";
      font-family: "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      font-size: 8.5pt;
      color: #64748b;
    }}
  }}
  @page :first {{
    @top-center {{ content: ""; }}
  }}
  body {{
    font-family: "Songti SC", "SimSun", "PingFang SC", serif;
    font-size: 10pt;
    line-height: 1.56;
    color: #1e293b;
    margin: 0;
  }}
  h1, h2, h3, h4 {{
    font-family: "PingFang SC", "Heiti SC", "SimHei", sans-serif;
    color: #0f172a;
    break-after: avoid;
    page-break-after: avoid;
  }}
  h1.doc-title {{
    font-size: 19pt;
    text-align: center;
    margin: 4pt 0 12pt 0;
    color: #0f172a;
    border-bottom: 2px solid #1d4ed8;
    padding-bottom: 8pt;
  }}
  h1 {{
    font-size: 14.5pt;
    margin: 15pt 0 7pt 0;
    border-bottom: 1px solid #cbd5e1;
    padding-bottom: 3pt;
  }}
  h2 {{
    font-size: 12pt;
    margin: 11pt 0 5pt 0;
    color: #1e3a8a;
  }}
  h3 {{
    font-size: 10.5pt;
    margin: 9pt 0 3.5pt 0;
  }}
  h4 {{
    font-size: 10.5pt;
    margin: 9pt 0 3pt 0;
    color: #334155;
  }}
  p {{
    margin: 0 0 6pt 0;
    text-align: justify;
  }}
  .meta-box {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-left: 4px solid #1d4ed8;
    border-radius: 4px;
    padding: 8pt 12pt;
    margin: 0 0 14pt 0;
    font-size: 10pt;
  }}
  .meta-line {{
    margin: 2pt 0;
    word-break: break-all;
  }}
  ul, ol {{
    margin: 4pt 0 8pt 0;
    padding-left: 20pt;
  }}
  ul.sub-list {{
    padding-left: 34pt;
    margin: 2pt 0 6pt 0;
  }}
  li {{
    margin-bottom: 3pt;
  }}
  code {{
    font-family: "SF Mono", Menlo, Consolas, monospace;
    font-size: 9pt;
    background: #f1f5f9;
    padding: 1pt 3.5pt;
    border-radius: 3px;
    color: #0f172a;
  }}
  pre {{
    font-family: "SF Mono", Menlo, Consolas, monospace;
    font-size: 8.5pt;
    line-height: 1.42;
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-left: 3px solid #64748b;
    padding: 6pt 9pt;
    margin: 5pt 0 8pt 0;
    white-space: pre-wrap;
    word-break: break-word;
    break-inside: avoid;
    page-break-inside: avoid;
  }}
  pre code {{
    background: transparent;
    padding: 0;
    font-size: inherit;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 6pt 0 10pt 0;
    font-size: 8.8pt;
    table-layout: auto;
  }}
  thead {{
    display: table-header-group;
  }}
  tr {{
    break-inside: avoid;
    page-break-inside: avoid;
  }}
  th, td {{
    border: 1px solid #94a3b8;
    padding: 4.5pt 6pt;
    vertical-align: top;
    text-align: left;
    word-break: normal;
    overflow-wrap: break-word;
  }}
  td code, th code {{
    overflow-wrap: anywhere;
  }}
  th {{
    background: #d9eaf7;
    font-family: "PingFang SC", "Heiti SC", sans-serif;
    font-weight: 600;
    color: #0f172a;
    word-break: keep-all;
    overflow-wrap: normal;
  }}
  th:first-child, td:first-child {{
    min-width: 58pt;
    word-break: normal;
    overflow-wrap: normal;
  }}
  td:first-child code {{
    overflow-wrap: anywhere;
  }}
</style>
</head>
<body>
{body}
</body>
</html>
"""


def render_pdf(md_path: Path, pdf_path: Path, *, header: str, title: str) -> None:
    chrome = Path(CHROME_BIN if CHROME_BIN.exists() else (shutil.which("google-chrome") or ""))
    if not chrome.exists():
        raise FileNotFoundError(f"Google Chrome binary not found at {CHROME_BIN}")

    html_doc = md_to_html(md_path.read_text(encoding="utf-8"), header=header, title=title)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        html_file = tmp_path / "report.html"
        profile_dir = tmp_path / "chrome_profile"
        html_file.write_text(html_doc, encoding="utf-8")
        subprocess.run(
            [
                str(chrome),
                "--headless",
                "--disable-gpu",
                f"--user-data-dir={profile_dir}",
                "--no-pdf-header-footer",
                f"--print-to-pdf={pdf_path.resolve()}",
                str(html_file.resolve()),
            ],
            check=True,
            capture_output=True,
            text=True,
        )


def main() -> None:
    ap = argparse.ArgumentParser(description="Render Markdown report to PDF via headless Chrome.")
    ap.add_argument("--md", required=True)
    ap.add_argument("--pdf", required=True)
    ap.add_argument("--header", default="软件与系统安全")
    ap.add_argument("--title", default="实验报告")
    args = ap.parse_args()
    render_pdf(Path(args.md), Path(args.pdf), header=args.header, title=args.title)
    print(f"Rendered PDF: {args.pdf} ({Path(args.pdf).stat().st_size} bytes)")


if __name__ == "__main__":
    main()
