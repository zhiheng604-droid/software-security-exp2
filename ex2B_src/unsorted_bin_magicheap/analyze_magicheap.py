#!/usr/bin/env python3
"""Static security audit and disassembly analyzer for HITCON magicheap."""

from __future__ import annotations

from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from pwn import ELF

BASE = Path(__file__).resolve().parent
BINARY = BASE / "magicheap"


def disassemble_symbol(elf: ELF, md: Cs, symbol: str, size: int) -> list[str]:
    addr = elf.symbols[symbol]
    code = elf.read(addr, size)
    return [f"0x{ins.address:06x}:\t{ins.mnemonic}\t{ins.op_str}" for ins in md.disasm(code, addr)]


def main() -> None:
    elf = ELF(str(BINARY), checksec=False)
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    required_symbols = ["main", "menu", "create_heap", "edit_heap", "delete_heap", "l33t", "magic", "heaparray"]
    for sym in required_symbols:
        assert sym in elf.symbols, f"Missing symbol: {sym}"

    assert elf.arch == "amd64"
    assert not elf.pie, "Expected No PIE binary"
    assert elf.nx, "Expected NX enabled"
    assert elf.canary, "Expected Stack Canary enabled"
    assert elf.relro == "Partial", f"Unexpected RELRO: {elf.relro}"
    assert elf.symbols["magic"] == 0x6020C0
    assert elf.symbols["heaparray"] == 0x6020E0

    print("=== magicheap Static Audit ===")
    print(f"Path: {BINARY}")
    print(elf.checksec(banner=False))
    print(f"magic (.bss):     0x{elf.symbols['magic']:06x}")
    print(f"heaparray (.bss): 0x{elf.symbols['heaparray']:06x} (gap = 0x{elf.symbols['heaparray'] - elf.symbols['magic']:x} bytes)")
    print(f"l33t():           0x{elf.symbols['l33t']:06x}")
    print(f"GOT entries:      free=0x{elf.got['free']:06x}, atoi=0x{elf.got['atoi']:06x}, puts=0x{elf.got['puts']:06x}")

    print("\n--- Disassembly: edit_heap (length input fed directly to read_input) ---")
    edit_span = elf.symbols["delete_heap"] - elf.symbols["edit_heap"]
    for line in disassemble_symbol(elf, md, "edit_heap", edit_span):
        print(line)

    print("\n--- Disassembly: main threshold check (4869 gate -> l33t) ---")
    for line in disassemble_symbol(elf, md, "main", 0xC0):
        if "1305" in line or "400c23" in line or "cmp" in line or "j" in line or "call" in line:
            print(line)


if __name__ == "__main__":
    main()
