#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/build_mac"
mkdir -p "$OUT"

if [ "$(uname -s)" = "Linux" ]; then
    make -C "$ROOT" clean all asan
    exit 0
fi

echo "[1/4] Compiling heapvault.c -> x86_64 object (baseline vulnerable source)..."
clang -arch x86_64 -O0 -Wall -Wextra -c "$ROOT/heapvault.c" -o "$OUT/heapvault.o"

echo "[2/4] Compiling heapvault_fixed.c -> x86_64 object (strict -Werror)..."
clang -arch x86_64 -O2 -Wall -Wextra -Werror -c "$ROOT/heapvault_fixed.c" -o "$OUT/heapvault_fixed.o"

echo "[3/4] Compiling local macOS host executables..."
clang -O0 -Wall -Wextra "$ROOT/heapvault.c" -o "$OUT/heapvault_host"
clang -O2 -Wall -Wextra -Werror -fstack-protector-strong "$ROOT/heapvault_fixed.c" -o "$OUT/heapvault_fixed_host"

echo "[4/4] Compiling AddressSanitizer + UBSan host binaries for bug/patch verification..."
clang -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer "$ROOT/heapvault.c" -o "$OUT/heapvault_asan"
clang -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer "$ROOT/heapvault_fixed.c" -o "$OUT/heapvault_fixed_asan"

file "$OUT/heapvault.o" "$OUT/heapvault_fixed.o" "$OUT/heapvault_fixed_host" "$OUT/heapvault_asan"
echo "All C syntax, x86_64 object, host, and ASan build checks passed."
