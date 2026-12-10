#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"

sudo apt-get update
sudo apt-get install -y build-essential gcc python3 python3-pip
python3 -m pip install -r "$ROOT/requirements.txt"

make -C "$ROOT/custom_heapvault" clean all
echo "Built custom_heapvault/heapvault and custom_heapvault/heapvault_fixed on Linux."
