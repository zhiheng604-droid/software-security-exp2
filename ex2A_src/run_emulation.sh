#!/usr/bin/env bash
# Unified macOS verification for Experiment 2A:
# 1) Static ELF & gadget assertions (`static_check.py`)
# 2) Payload / libc DRY_RUN checks across all 7 exploit.py scripts
# 3) Unicorn CPU-level ROP validation across all 7 binaries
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

echo "[CHECK] static assertions"
if "$PYTHON" "$ROOT/static_check.py" >"$RESULTS/static_check.log" 2>&1; then
  echo "[PASS] static_check"
else
  echo "[FAIL] static_check"
  tail -n 20 "$RESULTS/static_check.log"
  failed+=("static_check")
fi

echo "[CHECK] DRY_RUN payload & ELF consistency (all 7 scripts)"
if DRY_RUN=1 "$PYTHON" -c "
import subprocess, sys
from pathlib import Path
root = Path('$ROOT')
scripts = [
    'classroom/ret2text/exploit.py',
    'classroom/ret2shellcode/exploit.py',
    'classroom/ret2syscall/exploit.py',
    'classroom/ret2libc1/exploit.py',
    'classroom/ret2libc2/exploit.py',
    'classroom/ret2libc3/exploit.py',
    'ret2csu/exploit.py',
]
for rel in scripts:
    subprocess.run([sys.executable, str(root / rel)], check=True)
" >"$RESULTS/dry_run.log" 2>&1; then
  echo "[PASS] dry_run (7/7)"
else
  echo "[FAIL] dry_run"
  tail -n 20 "$RESULTS/dry_run.log"
  failed+=("dry_run")
fi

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
  echo "All 2A static, DRY_RUN, and 7 CPU-emulation checks passed. Logs: $RESULTS"
  echo "These checks validate ELF invariants & ROP control flow, not a real Linux execve shell."
else
  echo "Failed: ${failed[*]}"
  exit 1
fi
