#!/usr/bin/env bash
# CPU-level ROP validation with Unicorn: works on macOS/arm64 because it never
# executes a Linux binary natively. Prefers the project .venv when present.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -n "${PYTHON:-}" ]]; then
  :
elif [[ -x "$ROOT/../.venv/bin/python" ]]; then
  PYTHON="$ROOT/../.venv/bin/python"
else
  PYTHON="python3"
fi
RESULTS="$ROOT/results_mac"
mkdir -p "$RESULTS"

failed=()
for name in ret2text ret2shellcode ret2libc1 ret2libc2 ret2libc3 ret2csu; do
  echo "[RUN] $name"
  if "$PYTHON" "$ROOT/emulate_all.py" "$name" >"$RESULTS/$name.log" 2>&1; then
    echo "[PASS] $name"
  else
    echo "[FAIL] $name"
    tail -n 20 "$RESULTS/$name.log"
    failed+=("$name")
  fi
done

echo "[RUN] ret2syscall"
if "$PYTHON" "$ROOT/classroom/ret2syscall/emulate_ret2syscall.py" >"$RESULTS/ret2syscall.log" 2>&1; then
  echo "[PASS] ret2syscall"
else
  echo "[FAIL] ret2syscall"
  tail -n 20 "$RESULTS/ret2syscall.log"
  failed+=("ret2syscall")
fi

echo
if (( ${#failed[@]} == 0 )); then
  echo "All 7 CPU-emulation checks passed. Logs: $RESULTS"
  echo "These checks validate ROP control flow, not a real Linux execve shell."
else
  echo "Failed: ${failed[*]}"
  exit 1
fi
