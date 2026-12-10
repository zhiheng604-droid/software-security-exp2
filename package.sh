#!/usr/bin/env bash
# 组装课程提交包（命名严格按课件第 3 页 Commit Guides）
#   文件夹：姓名_学号_EX2A
#   1. 源码文件夹 姓名_学号_ex2A_src
#   2. 演示视频   姓名_学号_ex2A_play.mp4
#   3. 文档       姓名_学号_ex2A_report.pdf/docx
# 用法：bash package.sh 张三 202618008829001 [演示视频.mp4]
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "用法: bash package.sh <姓名> <学号> [演示视频.mp4] [EX2A|EX2B]" >&2
  exit 1
fi

NAME="$1"
SID="$2"
VIDEO="${3:-}"
PART="${4:-EX2A}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

case "$PART" in
  EX2A|2A)
    UPPER="EX2A"
    LOWER="ex2A"
    ;;
  EX2B|2B)
    UPPER="EX2B"
    LOWER="ex2B"
    ;;
  *)
    echo "未知实验编号: $PART（可选 EX2A 或 EX2B）" >&2
    exit 1
    ;;
esac

STAGE="$ROOT/build/${NAME}_${SID}_${UPPER}"
ZIP="$ROOT/build/${NAME}_${SID}_${UPPER}.zip"

rm -rf "$STAGE"
mkdir -p "$STAGE"

# 1. 源码文件夹（去掉虚拟环境、缓存、IDA 库、宿主临时编译及 Linux 复跑产物）
SRC="$STAGE/${NAME}_${SID}_${LOWER}_src"
rsync -a \
  --exclude '__pycache__' --exclude '*.pyc' --exclude '.venv' \
  --exclude '*.idb' --exclude '*.i64' --exclude 'results_linux' \
  --exclude 'build_mac' --exclude '.DS_Store' \
  "$ROOT/${LOWER}_src/" "$SRC/"

# 2. 文档（DOCX 必需；仅当 PDF 不早于 DOCX 时一并放入）
DOCX="$ROOT/${LOWER}_report_draft.docx"
if [[ ! -f "$DOCX" ]]; then
  echo "缺少 ${LOWER}_report_draft.docx，请先运行: python3 build_report.py" >&2
  exit 1
fi
cp "$DOCX" "$STAGE/${NAME}_${SID}_${LOWER}_report.docx"
for pdf in "$ROOT/${NAME}_${SID}_${LOWER}_report.pdf" "$ROOT/${LOWER}_report.pdf"; do
  if [[ -f "$pdf" ]]; then
    if [[ "$pdf" -ot "$DOCX" ]]; then
      echo "提示：跳过过时 PDF ($pdf 早于 $DOCX)，请重新运行 build_pdf.sh 后再打包 PDF" >&2
    else
      cp "$pdf" "$STAGE/${NAME}_${SID}_${LOWER}_report.pdf"
      break
    fi
  fi
done
[[ -f "$STAGE/${NAME}_${SID}_${LOWER}_report.pdf" ]] || \
  echo "提示：未纳入最新 PDF（课件要求 pdf/docx 二选一即可），当前压缩包已包含最新 DOCX" >&2

# 3. 演示视频
if [[ -n "$VIDEO" ]]; then
  cp "$VIDEO" "$STAGE/${NAME}_${SID}_${LOWER}_play.mp4"
else
  echo "提示：未提供 MP4，请把视频命名为 ${NAME}_${SID}_${LOWER}_play.mp4 放入 $STAGE/" >&2
fi

# 4. 打包（仅 ZIP、不加密）
rm -f "$ZIP"
(cd "$ROOT/build" && zip -qr "$(basename "$ZIP")" "$(basename "$STAGE")")
echo "已生成: $ZIP"
