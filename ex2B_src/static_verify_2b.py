#!/usr/bin/env python3
"""Static and compiled-artifact assertions for Experiment 2B."""

from __future__ import annotations

import subprocess
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from pwn import ELF

ROOT = Path(__file__).resolve().parent


def main() -> None:
    magicheap = ROOT / "unsorted_bin_magicheap" / "magicheap"
    elf = ELF(str(magicheap), checksec=False)
    assert elf.arch == "amd64" and not elf.pie and elf.nx and elf.canary
    assert elf.symbols["magic"] == 0x6020C0
    assert elf.symbols["heaparray"] == 0x6020E0
    assert elf.symbols["l33t"] == 0x400C23

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    edit_span = elf.symbols["delete_heap"] - elf.symbols["edit_heap"]
    insns = [
        f"{ins.mnemonic} {ins.op_str}".strip()
        for ins in md.disasm(elf.read(elf.symbols["edit_heap"], edit_span), elf.symbols["edit_heap"])
    ]
    assert any("call" in line and hex(elf.symbols["read_input"]) in line for line in insns)

    obj_dir = ROOT / "custom_heapvault" / "build_mac"
    if not (obj_dir / "heapvault.o").exists() or not (obj_dir / "heapvault_fixed.o").exists():
        subprocess.run(["bash", str(ROOT / "custom_heapvault" / "compile_check.sh")], check=True)
    for obj_name in ["heapvault.o", "heapvault_fixed.o"]:
        obj = obj_dir / obj_name
        assert obj.exists(), f"Missing {obj}; run gen_evidence_2b.py first"
        nm_out = subprocess.check_output(["nm", str(obj)], text=True)
        for expected in ["create_entry", "update_entry", "archive_entry", "check_audit_gate"]:
            assert expected in nm_out, f"{expected} missing in {obj_name}"

    fixed_src = (ROOT / "custom_heapvault" / "heapvault_fixed.c").read_text(encoding="utf-8")
    assert "(size_t)new_len > g_slots[idx].cap" in fixed_src
    assert "g_slots[idx].buf = NULL;" in fixed_src
    print("All Experiment 2B static assertions passed.")


if __name__ == "__main__":
    main()
