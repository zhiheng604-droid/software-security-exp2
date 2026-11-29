#!/usr/bin/env bash
# 用本机 Microsoft Word 把报告导出为 PDF（macOS）。
# 也可直接用 Word/WPS 手动“另存为 PDF”。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$ROOT/ex2A_report_draft.docx"
OUT="${1:-$ROOT/ex2A_report.pdf}"
[[ -f "$SRC" ]] || { echo "先运行: python3 build_report.py" >&2; exit 1; }
osascript <<APPLESCRIPT
tell application "Microsoft Word"
    set d to open file name ("$SRC" as POSIX file as text)
    save as d file name ("$OUT" as POSIX file as text) file format format PDF
    close d saving no
end tell
APPLESCRIPT
echo "已生成: $OUT"
