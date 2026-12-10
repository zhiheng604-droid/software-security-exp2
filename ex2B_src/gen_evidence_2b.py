#!/usr/bin/env python3
"""Generate static ELF, symbol, disassembly, and object evidence for Experiment 2B."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from pwn import ELF

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "evidence"


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).strip()


def inspect_compiled_object(obj_path: Path) -> str:
    """Inspect a compiled ELF (Linux) or Mach-O (macOS) x86_64 object."""
    lines = [f"=== Compiled Object: {obj_path.name} ==="]
    file_desc = subprocess.check_output(["file", str(obj_path)], text=True).strip()
    lines.append(file_desc)
    nm_out = subprocess.check_output(["nm", "-n", str(obj_path)], text=True).strip()
    lines.append("Symbols (nm):")
    for row in nm_out.splitlines():
        lines.append(f"  {row}")
    if "Mach-O" in file_desc:
        dis = subprocess.check_output(["otool", "-tV", str(obj_path)], text=True)
    else:
        dis = subprocess.check_output(["objdump", "-d", "-M", "intel", str(obj_path)], text=True)
    lines.append("\nDisassembly excerpt (update_entry / archive_entry):")
    keep = False
    count = 0
    for row in dis.splitlines():
        if "_update_entry" in row or "update_entry>:" in row or "_archive_entry" in row or "archive_entry>:" in row:
            keep = True
        elif keep and row.startswith("_") and "update_entry" not in row and "archive_entry" not in row:
            keep = False
        if keep and count < 70:
            lines.append(row)
            count += 1
    return "\n".join(lines) + "\n"


def inspect_magicheap() -> str:
    bin_path = ROOT / "unsorted_bin_magicheap" / "magicheap"
    elf = ELF(str(bin_path), checksec=False)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    lines = [
        f"=== ELF Binary: {bin_path.name} ===",
        strip_ansi(elf.checksec(banner=False)),
        "Symbols:",
    ]
    for name in ["main", "menu", "create_heap", "edit_heap", "delete_heap", "l33t", "magic", "heaparray"]:
        lines.append(f"  {name:14s}: 0x{elf.symbols[name]:06x}")
    lines.append("GOT:")
    for name in ["free", "puts", "printf", "read", "atoi", "malloc", "system", "exit"]:
        if name in elf.got:
            lines.append(f"  {name:14s}: 0x{elf.got[name]:06x}")

    spans = [
        ("create_heap", elf.symbols["edit_heap"] - elf.symbols["create_heap"]),
        ("edit_heap", elf.symbols["delete_heap"] - elf.symbols["edit_heap"]),
        ("l33t", 0x18),
        ("main", 0x115),
    ]
    for fn, length in spans:
        addr = elf.symbols[fn]
        lines.append(f"\n--- Disassembly ({fn}) ---")
        for ins in md.disasm(elf.read(addr, length), addr):
            lines.append(f"0x{ins.address:06x}:\t{ins.mnemonic}\t{ins.op_str}")
    return "\n".join(lines) + "\n"


def main() -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    subprocess.run(["bash", str(ROOT / "custom_heapvault" / "compile_check.sh")], check=True)

    (EVIDENCE / "magicheap.txt").write_text(inspect_magicheap(), encoding="utf-8")
    obj_dir = ROOT / "custom_heapvault" / "build_mac"
    hv_vuln = inspect_compiled_object(obj_dir / "heapvault.o")
    hv_fixed = inspect_compiled_object(obj_dir / "heapvault_fixed.o")
    (EVIDENCE / "heapvault_objects.txt").write_text(hv_vuln + "\n" + hv_fixed, encoding="utf-8")
    print(f"wrote 2B evidence files into {EVIDENCE}")


if __name__ == "__main__":
    main()
