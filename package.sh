#!/usr/bin/env bash
# 组装课程提交包（命名严格按课件第 3 页 Commit Guides）
#   文件夹：姓名_学号_EX2A
#   1. 源码文件夹 姓名_学号_ex2A_src
#   2. 演示视频   姓名_学号_ex2A_play.mp4
#   3. 文档       姓名_学号_ex2A_report.pdf/docx
# 用法：bash package.sh 张三 202618008829001 [演示视频.mp4]
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "用法: bash package.sh <姓名> <学号> [演示视频.mp4]" >&2
  exit 1
fi

NAME="$1"
SID="$2"
VIDEO="${3:-}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAGE="$ROOT/build/${NAME}_${SID}_EX2A"
ZIP="$ROOT/build/${NAME}_${SID}_EX2A.zip"

rm -rf "$STAGE"
mkdir -p "$STAGE"

# 1. 源码文件夹（去掉虚拟环境、缓存、IDA 库与复跑产物）
SRC="$STAGE/${NAME}_${SID}_ex2A_src"
rsync -a \
  --exclude '__pycache__' --exclude '*.pyc' --exclude '.venv' \
  --exclude '*.idb' --exclude '*.i64' --exclude 'results_linux' \
  "$ROOT/ex2A_src/" "$SRC/"

# 2. 文档（DOCX 必需；有 PDF 则一并放入）
DOCX="$ROOT/ex2A_report_draft.docx"
if [[ ! -f "$DOCX" ]]; then
  echo "缺少 ex2A_report_draft.docx，请先运行: python3 build_report.py" >&2
  exit 1
fi
cp "$DOCX" "$STAGE/${NAME}_${SID}_ex2A_report.docx"
for pdf in "$ROOT/${NAME}_${SID}_ex2A_report.pdf" "$ROOT/ex2A_report.pdf"; do
  if [[ -f "$pdf" ]]; then
    cp "$pdf" "$STAGE/${NAME}_${SID}_ex2A_report.pdf"
    break
  fi
done
[[ -f "$STAGE/${NAME}_${SID}_ex2A_report.pdf" ]] || \
  echo "提示：未找到 PDF（先运行 bash build_pdf.sh），课件写 pdf/docx，二者其一即可" >&2

# 3. 演示视频
if [[ -n "$VIDEO" ]]; then
  cp "$VIDEO" "$STAGE/${NAME}_${SID}_ex2A_play.mp4"
else
  echo "提示：未提供 MP4，请把视频命名为 ${NAME}_${SID}_ex2A_play.mp4 放入 $STAGE/" >&2
fi

# 4. 打包（仅 ZIP、不加密）
rm -f "$ZIP"
(cd "$ROOT/build" && zip -qr "$(basename "$ZIP")" "$(basename "$STAGE")")
echo "已生成: $ZIP"
