#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
PY="$ROOT/../.venv/bin/python"
if [ ! -x "$PY" ]; then
    PY="$(command -v python3)"
fi

mkdir -p "$ROOT/results_mac"
echo "[1/3] Running magicheap static audit..."
"$PY" "$ROOT/unsorted_bin_magicheap/analyze_magicheap.py" | tee "$ROOT/results_mac/magicheap_audit.log"

echo "[2/3] Generating 2B static & x86_64 ELF object evidence..."
"$PY" "$ROOT/gen_evidence_2b.py" | tee "$ROOT/results_mac/evidence_2b.log"

echo "[3/3] Running Unicorn ELF + ptmalloc2 invariant suite..."
"$PY" "$ROOT/ptmalloc2_lab.py" | tee "$ROOT/results_mac/ptmalloc2_lab.log"

echo "All 2B macOS static, cross-compile, and Unicorn/ptmalloc2 checks passed."
