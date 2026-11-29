#!/usr/bin/env bash
# Run every exploit with TEST=1 on a real Linux host (x86_64 + 32-bit libs).
# Keeps going after a failure so one broken case cannot hide the others.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
RESULTS="$ROOT/results_linux"
mkdir -p "$RESULTS"

cases=(
  "classroom/ret2text"
  "classroom/ret2shellcode"
  "classroom/ret2syscall"
  "classroom/ret2libc1"
  "classroom/ret2libc2"
  "classroom/ret2libc3"
  "ret2csu"
)

failed=()
for case_path in "${cases[@]}"; do
  name="$(basename "$case_path")"
  log="$RESULTS/${name}.log"
  echo "[RUN] $name"
  if (cd "$ROOT/$case_path" && "$PYTHON" exploit.py TEST=1) >"$log" 2>&1; then
    echo "[PASS] $name  (log: $log)"
  else
    echo "[FAIL] $name  (log: $log)"
    tail -n 20 "$log"
    failed+=("$name")
  fi
done

echo
echo "===== summary ====="
if (( ${#failed[@]} == 0 )); then
  echo "All ${#cases[@]} runtime checks passed."
else
  echo "Failed: ${failed[*]}"
  exit 1
fi
