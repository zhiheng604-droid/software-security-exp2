#!/usr/bin/env bash
# 默认通过 Headless Google Chrome (`render_pdf.py`) 从最新 Markdown 生成确定性 A4 PDF；
# 若显式传入 `--word`，则改为调用本机 Microsoft Word 导出 PDF。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$ROOT/.venv/bin/python"
if [ ! -x "$PY" ]; then
    PY="$(command -v python3)"
fi

USE_WORD=0
if [ "${1:-}" = "--word" ]; then
    USE_WORD=1
    shift
fi

if [ "$#" -ge 2 ]; then
    SRC="$1"
    OUT="$2"
else
    SRC="$ROOT/ex2A_report_draft.docx"
    OUT="${1:-$ROOT/ex2A_report.pdf}"
fi

MD="${SRC%_draft.docx}_draft.md"
HEADER="软件与系统安全 · 实验 2A"
TITLE="实验 2A：基于栈溢出的 ROP 利用"
if [[ "$(basename "$OUT")" == *"ex2B"* || "$(basename "$SRC")" == *"ex2B"* ]]; then
    HEADER="软件与系统安全 · 实验 2B"
    TITLE="实验 2B：glibc ptmalloc2 堆机制剖析、magicheap 案例审计与原创堆安全靶标设计"
fi

SRC_NAME="$(basename "$SRC")"
if [ "$USE_WORD" -eq 1 ] && command -v osascript >/dev/null 2>&1 && osascript -e 'with timeout of 2 seconds' -e 'tell application "Microsoft Word" to get version' -e 'end timeout' >/dev/null 2>&1; then
    osascript <<APPLESCRIPT && { echo "Word exported: $OUT"; exit 0; }
tell application "Microsoft Word"
    repeat with docItem in (get documents)
        if (name of docItem is "$SRC_NAME") then
            close docItem saving no
        end if
    end repeat
    open ("$SRC" as POSIX file)
    set d to active document
    save as d file name ("$OUT" as POSIX file as text) file format format PDF
    close d saving no
end tell
APPLESCRIPT
fi

if [ -f "$MD" ]; then
    "$PY" "$ROOT/render_pdf.py" --md "$MD" --pdf "$OUT" --header "$HEADER" --title "$TITLE"
else
    echo "错误：未找到源文件 $MD" >&2
    exit 1
fi
