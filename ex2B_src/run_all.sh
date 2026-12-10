#!/usr/bin/env bash
# Native Linux runtime verification for Experiment 2B (compiles ELF + ASan builds
# and executes static, sanitizer, and ptmalloc2 invariant suites).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
RESULTS="$ROOT/results_linux"
mkdir -p "$RESULTS"

failed=()

echo "[1/4] Building heapvault & heapvault_fixed Linux ELFs (+ASan)..."
if make -C "$ROOT/custom_heapvault" clean all asan >"$RESULTS/build_linux.log" 2>&1; then
  echo "[PASS] custom_heapvault build"
else
  echo "[FAIL] custom_heapvault build"
  tail -n 20 "$RESULTS/build_linux.log"
  failed+=("build")
fi

echo "[2/4] Auditing magicheap ELF..."
if "$PYTHON" "$ROOT/unsorted_bin_magicheap/analyze_magicheap.py" >"$RESULTS/magicheap_audit.log" 2>&1; then
  echo "[PASS] magicheap_audit"
else
  echo "[FAIL] magicheap_audit"
  failed+=("magicheap_audit")
fi

echo "[3/4] Running static assertions..."
if "$PYTHON" "$ROOT/static_verify_2b.py" >"$RESULTS/static_verify_2b.log" 2>&1; then
  echo "[PASS] static_verify_2b"
else
  echo "[FAIL] static_verify_2b"
  failed+=("static_verify_2b")
fi

echo "[4/4] Running Linux native check on heapvault_fixed & ptmalloc2 invariants..."
if ASAN_OPTIONS="detect_leaks=0" "$ROOT/custom_heapvault/heapvault_fixed" < <(printf '1\n32\n%032d\n2\n0\n128\n3\n0\n4\n5\n6\n' 0) >"$RESULTS/heapvault_fixed_linux.log" 2>&1; then
  grep -q "Rejected: length exceeds allocated slot capacity." "$RESULTS/heapvault_fixed_linux.log" && echo "[PASS] heapvault_fixed_linux" || failed+=("heapvault_fixed_linux")
else
  echo "[FAIL] heapvault_fixed_linux"
  failed+=("heapvault_fixed_linux")
fi

echo
if (( ${#failed[@]} == 0 )); then
  echo "All Linux Experiment 2B checks passed. Logs: $RESULTS"
else
  echo "Failed: ${failed[*]}"
  exit 1
fi
