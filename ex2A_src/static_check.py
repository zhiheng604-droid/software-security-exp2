#!/usr/bin/env python3
"""Static ELF, checksec, symbol, string, and CSU gadget assertions for Experiment 2A."""

from __future__ import annotations

import re
from hashlib import sha256
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from pwn import ELF, ROP, context


def run_checks(root: Path | None = None) -> None:
    context.log_level = "error"
    base = root or Path(__file__).resolve().parent
    binaries = [
        base / "classroom/ret2text/ret2text",
        base / "classroom/ret2shellcode/ret2shellcode",
        base / "classroom/ret2syscall/rop",
        base / "classroom/ret2libc1/ret2libc1",
        base / "classroom/ret2libc2/ret2libc2",
        base / "classroom/ret2libc3/ret2libc3",
        base / "ret2csu/level5",
    ]
    for path in binaries:
        elf = ELF(str(path), checksec=False)
        print("\n=== %s ===" % path.relative_to(base))
        print("sha256=%s" % sha256(path.read_bytes()).hexdigest())
        print(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", elf.checksec()))

    elf = ELF(str(binaries[0]), checksec=False)
    print("ret2text target=%#x" % (elf.symbols["secure"] + 0x3D))
    assert elf.symbols["secure"] + 0x3D == 0x0804863A

    elf = ELF(str(binaries[1]), checksec=False)
    print("ret2shellcode buf2=%#x" % elf.symbols["buf2"])
    assert elf.symbols["buf2"] == 0x0804A080

    elf = ELF(str(binaries[2]), checksec=False)
    rop = ROP(elf)
    addresses = {
        "pop_eax": rop.find_gadget(["pop eax", "ret"]).address,
        "pop_edx_ecx_ebx": rop.find_gadget(["pop edx", "pop ecx", "pop ebx", "ret"]).address,
        "int_0x80": next(elf.search(b"\xcd\x80", executable=True)),
        "binsh": next(elf.search(b"/bin/sh\x00")),
    }
    print("ret2syscall %s" % {key: hex(value) for key, value in addresses.items()})
    assert addresses == {
        "pop_eax": 0x080BB196,
        "pop_edx_ecx_ebx": 0x0806EB90,
        "int_0x80": 0x08049421,
        "binsh": 0x080BE408,
    }

    for index, name in [(3, "ret2libc1"), (4, "ret2libc2")]:
        elf = ELF(str(binaries[index]), checksec=False)
        print("%s plt=%s buf2=%#x" % (
            name,
            {key: hex(value) for key, value in elf.plt.items()},
            elf.symbols.get("buf2", 0),
        ))

    elf = ELF(str(binaries[5]), checksec=False)
    print("ret2libc3 puts@plt=%#x __libc_start_main@got=%#x _start=%#x" % (
        elf.plt["puts"], elf.got["__libc_start_main"], elf.symbols["_start"]
    ))

    elf = ELF(str(binaries[6]), checksec=False)
    csu = elf.symbols["__libc_csu_init"]
    print("ret2csu __libc_csu_init=%#x call=%#x pop=%#x" % (csu, csu + 0x40, csu + 0x5A))
    assert (csu + 0x40, csu + 0x5A) == (0x400600, 0x40061A)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for address, size in [(csu + 0x40, 0x25), (csu + 0x5A, 0x0B)]:
        for insn in md.disasm(elf.read(address, size), address):
            print("%#x:\t%s\t%s" % (insn.address, insn.mnemonic, insn.op_str))
    print("\nAll static assertions passed.")


if __name__ == "__main__":
    run_checks()
