#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
  echo "Please use an x86_64 Linux virtual machine." >&2
  exit 1
fi

sudo apt-get update
sudo apt-get install -y python3 python3-pip binutils gdb gcc gcc-multilib libc6-i386 git
python3 -m pip install --user -r "$ROOT/requirements.txt"

find "$ROOT" -type f \( -name 'exploit.py' -o -name 'ret2text' -o -name 'ret2shellcode' -o -name 'rop' -o -name 'ret2libc1' -o -name 'ret2libc2' -o -name 'ret2libc3' -o -name 'level5' \) -exec chmod +x {} +
chmod +x "$ROOT/run_all.sh"

python3 - <<'PY'
from pathlib import Path
for path in ("/lib/i386-linux-gnu/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"):
    if not Path(path).exists():
        raise SystemExit("Missing runtime libc: " + path)
PY

echo "Environment ready. Run: $ROOT/run_all.sh"
