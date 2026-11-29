#!/usr/bin/env bash
# 组装课程提交包：姓名_学号_EX2A.zip
# 用法：bash package.sh 张三 202618008829001 video.mp4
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

# 1. 源码（去掉虚拟环境、缓存与运行时产物）
mkdir -p "$STAGE/${NAME}_${SID}_ex2A_src"
rsync -a \
  --exclude '__pycache__' --exclude '*.pyc' --exclude '.venv' \
  "$ROOT/ex2A_src/" "$STAGE/${NAME}_${SID}_ex2A_src/"

# 2. 报告（DOCX 必须存在；PDF 若有则一并打包）
if [[ ! -f "$ROOT/ex2A_report_draft.docx" ]]; then
  echo "缺少 ex2A_report_draft.docx，请先运行: python3 build_report.py" >&2
  exit 1
fi
cp "$ROOT/ex2A_report_draft.docx" "$STAGE/${NAME}_${SID}_EX2A报告.docx"
for pdf in "$ROOT"/*.pdf; do
  [[ -e "$pdf" ]] || continue
  case "$(basename "$pdf")" in
    "实验 2 讲解 2026.pdf") continue ;;
  esac
  cp "$pdf" "$STAGE/${NAME}_${SID}_EX2A报告.pdf"
done

# 3. 演示视频
if [[ -n "$VIDEO" ]]; then
  cp "$VIDEO" "$STAGE/${NAME}_${SID}_演示.mp4"
else
  echo "提示：未提供 MP4，请手动把演示视频放入 $STAGE/" >&2
fi

# 4. 打包（仅 ZIP、不加密）
rm -f "$ZIP"
(cd "$ROOT/build" && zip -qr "$(basename "$ZIP")" "$(basename "$STAGE")")
echo "已生成: $ZIP"
unzip -l "$ZIP" | tail -n 5
