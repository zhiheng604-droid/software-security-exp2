#!/usr/bin/env python3
"""Generate textual evidence for every exercise from the binaries themselves.

Running this on the Mac is not a substitute for executing the exploits, but it
turns each address quoted in the report into a reproducible artifact instead
of a hand-copied screenshot.
"""
import io
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

from pwn import ELF, ROP, context

context.log_level = "error"
ROOT = Path(__file__).resolve().parent
OUT = ROOT / "evidence"
OUT.mkdir(exist_ok=True)

CASES = [
    ("ret2text", ROOT / "classroom/ret2text/ret2text"),
    ("ret2shellcode", ROOT / "classroom/ret2shellcode/ret2shellcode"),
    ("ret2syscall", ROOT / "classroom/ret2syscall/rop"),
    ("ret2libc1", ROOT / "classroom/ret2libc1/ret2libc1"),
    ("ret2libc2", ROOT / "classroom/ret2libc2/ret2libc2"),
    ("ret2libc3", ROOT / "classroom/ret2libc3/ret2libc3"),
    ("ret2csu", ROOT / "ret2csu/level5"),
]


def checksec(elf):
    buf = io.StringIO()
    with redirect_stdout(buf):
        print(elf.checksec())
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", buf.getvalue()).strip()


def segment_table(elf):
    lines = []
    for seg in elf.segments:
        h = seg.header
        if "LOAD" not in str(h.p_type) and "STACK" not in str(h.p_type):
            continue
        perm = "".join(c for c, bit in zip("RWX", (4, 2, 1)) if h.p_flags & bit)
        lines.append("%-10s vaddr=%#010x memsz=%#08x flags=%s" % (h.p_type, h.p_vaddr, h.p_memsz, perm))
    return "\n".join(lines)


def gadget_report(elf, wanted):
    rop = ROP(elf)
    lines = []
    for spec in wanted:
        try:
            g = rop.find_gadget(spec)
            lines.append("%-45s %#x" % ("; ".join(spec), g.address))
        except Exception:
            lines.append("%-45s (not found)" % "; ".join(spec))
    return "\n".join(lines)


def disasm(elf, start, end, label):
    """Disassemble with capstone: macOS has no i386 objdump for pwntools."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

    md = Cs(CS_ARCH_X86, CS_MODE_64 if elf.bits == 64 else CS_MODE_32)
    lines = ["; %s" % label]
    for insn in md.disasm(elf.read(start, end - start), start):
        lines.append("  %#06x: %-24s %s %s" % (insn.address, insn.bytes.hex(), insn.mnemonic, insn.op_str))
    return "\n".join(lines)


def main():
    summary = []
    for name, path in CASES:
        elf = ELF(str(path), checksec=False)
        parts = [
            "## %s" % name,
            "path: %s" % path.relative_to(ROOT),
            "arch: %s  bits: %d  endian: %s" % (elf.arch, elf.bits, elf.endian),
            "",
            "### checksec",
            checksec(elf),
            "",
            "### segments",
            segment_table(elf),
        ]

        if name == "ret2text":
            secure = elf.symbols["secure"]
            parts += [
                "",
                "### entry points",
                "secure            %#x" % secure,
                "secure + 0x3d     %#x  (start of the code that loads /bin/sh)" % (secure + 0x3D),
                "",
                disasm(elf, secure, secure + 0x60, "secure() head"),
            ]
        elif name == "ret2shellcode":
            gnu_stack = next(s for s in elf.segments if s.header.p_type == "PT_GNU_STACK")
            parts += [
                "",
                "### buf2 and executable-stack flag",
                "buf2              %#x" % elf.symbols["buf2"],
                "PT_GNU_STACK      flags=%s (X set => READ_IMPLIES_EXEC on old 32-bit kernels)"
                % "".join(c for c, bit in zip("RWX", (4, 2, 1)) if gnu_stack.header.p_flags & bit),
            ]
        elif name == "ret2syscall":
            parts += [
                "",
                "### gadgets and string",
                "pop eax ; ret                          %#x" % ROP(elf).find_gadget(["pop eax", "ret"]).address,
                "pop edx ; pop ecx ; pop ebx ; ret      %#x"
                % ROP(elf).find_gadget(["pop edx", "pop ecx", "pop ebx", "ret"]).address,
                "int 0x80                               %#x"
                % next(elf.search(b"\xcd\x80", executable=True)),
                "/bin/sh                                %#x" % next(elf.search(b"/bin/sh\x00")),
            ]
        elif name in ("ret2libc1", "ret2libc2", "ret2libc3"):
            parts += [
                "",
                "### plt / got / strings",
                "system@plt        %#x" % elf.plt["system"] if "system" in elf.plt else "system@plt        (absent)",
            ]
            if name == "ret2libc2":
                parts += [
                    "gets@plt          %#x" % elf.plt["gets"],
                    "pop ebx ; ret     %#x" % ROP(elf).find_gadget(["pop ebx", "ret"]).address,
                    "buf2              %#x" % elf.symbols["buf2"],
                ]
            if name == "ret2libc3":
                parts += [
                    "puts@plt                      %#x" % elf.plt["puts"],
                    "__libc_start_main@got         %#x" % elf.got["__libc_start_main"],
                    "_start                        %#x" % elf.symbols["_start"],
                ]
            if name == "ret2libc1":
                try:
                    parts.append("/bin/sh                       %#x" % next(elf.search(b"/bin/sh\x00")))
                except StopIteration:
                    parts.append("/bin/sh                       (absent from this binary)")
        elif name == "ret2csu":
            csu = elf.symbols["__libc_csu_init"]
            parts += [
                "",
                "### __libc_csu_init",
                "__libc_csu_init   %#x" % csu,
                "csu_call          %#x" % (csu + 0x40),
                "csu_pop           %#x" % (csu + 0x5A),
                "main              %#x" % elf.symbols["main"],
                "bss               %#x" % elf.bss(),
                "write@got         %#x" % elf.got["write"],
                "read@got          %#x" % elf.got["read"],
                "",
                disasm(elf, csu, csu + 0x68, "__libc_csu_init"),
            ]

        text = "\n".join(parts) + "\n"
        (OUT / ("%s.txt" % name)).write_text(text)
        summary.append("%-14s %s" % (name, path.name))

    print("wrote %d files into %s" % (len(summary), OUT))
    for row in summary:
        print(" ", row)


if __name__ == "__main__":
    sys.exit(main())
