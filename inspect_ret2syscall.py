from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from pwn import ELF, context

context.log_level = "error"
path = Path(__file__).resolve().parent / "ex2A_src/classroom/ret2syscall/rop"
elf = ELF(str(path), checksec=False)
main = elf.symbols["main"]
md = Cs(CS_ARCH_X86, CS_MODE_32)
for insn in md.disasm(elf.read(main, 0x90), main):
    print("%#x:\t%s\t%s" % (insn.address, insn.mnemonic, insn.op_str))
print("main=%#x gets=%#x" % (main, elf.symbols["gets"]))
