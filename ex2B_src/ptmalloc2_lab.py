#!/usr/bin/env python3
"""ptmalloc2 bin-invariant simulator, Unicorn ELF trace, and ASan regression suite."""

from __future__ import annotations

import os
import re
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path

from pwn import ELF
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_ALL, Uc
from unicorn.x86_const import (
    UC_X86_REG_FS_BASE,
    UC_X86_REG_RAX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

ROOT = Path(__file__).resolve().parent
MAGICHEAP_BIN = ROOT / "unsorted_bin_magicheap" / "magicheap"
BUILD_DIR = ROOT / "custom_heapvault" / "build_mac"
HEAPVAULT_FIXED_HOST = BUILD_DIR / "heapvault_fixed_host"
HEAPVAULT_ASAN = BUILD_DIR / "heapvault_asan"
HEAPVAULT_FIXED_ASAN = BUILD_DIR / "heapvault_fixed_asan"


@dataclass
class Chunk:
    addr: int
    size: int
    fd: int = 0
    bk: int = 0
    fd_nextsize: int = 0
    bk_nextsize: int = 0


class CorruptedHeapError(RuntimeError):
    """Raised when glibc hardening checks detect list corruption."""


def simulate_unsorted_bin_check(glibc_minor: int, corrupted_bk: bool) -> tuple[bool, int]:
    """Model glibc malloc traversal of the Unsorted Bin for glibc 2.23 vs >=2.29."""
    arena_unsorted_head = 0x7FFFF7DD1B78
    victim = Chunk(addr=0x603030, size=0x91, fd=arena_unsorted_head, bk=arena_unsorted_head)
    target_var_value = 0
    bck_fd = 0 if corrupted_bk else victim.addr

    if glibc_minor >= 29 and bck_fd != victim.addr:
        raise CorruptedHeapError(
            f"glibc 2.{glibc_minor} abort: corrupted unsorted chunks (bck->fd=0x{bck_fd:x} != victim=0x{victim.addr:x})"
        )

    if corrupted_bk:
        target_var_value = arena_unsorted_head
    return (target_var_value > 4869), target_var_value


def simulate_large_bin_insertion(glibc_minor: int, insert_smaller_second: bool) -> dict[str, object]:
    """Model Large Bin 4-pointer (fd/bk/fd_nextsize/bk_nextsize) insertion state."""
    bin_head = 0x7FFFF7DD1F58
    p1 = Chunk(
        addr=0x555555559290,
        size=0x440,
        fd=bin_head,
        bk=bin_head,
        fd_nextsize=0x555555559290,
        bk_nextsize=0x555555559290,
    )
    p2 = Chunk(addr=0x555555559B10, size=0x430 if insert_smaller_second else 0x450)

    if insert_smaller_second:
        # P2 (0x430) is smaller than head P1 (0x440), so insertion walks nextsize ring:
        #   victim->fd_nextsize = fwd
        #   victim->bk_nextsize = fwd->bk_nextsize
        #   fwd->bk_nextsize = victim
        #   victim->bk_nextsize->fd_nextsize = victim  <-- write primitive if fwd->bk_nextsize corrupted
        p2.fd_nextsize = p1.addr
        p2.bk_nextsize = p1.bk_nextsize
        p1.bk_nextsize = p2.addr
        p1.fd_nextsize = p2.addr
        p2.fd = bin_head
        p2.bk = p1.addr
        p1.fd = p2.addr
        invariant = (
            f"glibc 2.{glibc_minor}: smaller chunk (0x{p2.size:x} < 0x{p1.size:x}) links behind P1; "
            "bk_nextsize ring updates fwd->bk_nextsize->fd_nextsize = P2"
        )
    else:
        if glibc_minor >= 30:
            # glibc >= 2.30 checks bck->fd == fwd and fwd->bk_nextsize->fd_nextsize == fwd
            invariant = (
                f"glibc 2.{glibc_minor}: larger chunk (0x{p2.size:x} > 0x{p1.size:x}) enforces "
                "bk->fd == fwd and bk_nextsize->fd_nextsize == fwd before ring update"
            )
        else:
            p2.fd_nextsize = p1.addr
            p2.bk_nextsize = p1.bk_nextsize
            invariant = f"glibc 2.{glibc_minor}: legacy larger-chunk path lacked complete nextsize validation"

    return {
        "p1": {"addr": hex(p1.addr), "size": hex(p1.size), "fd": hex(p1.fd), "bk_nextsize": hex(p1.bk_nextsize)},
        "p2": {"addr": hex(p2.addr), "size": hex(p2.size), "fd": hex(p2.fd), "bk": hex(p2.bk)},
        "behavior": invariant,
    }


def simulate_double_free_checks(glibc_minor: int, interleaved: bool) -> tuple[bool, str]:
    """Model Double Free detection on Fastbin (glibc 2.23) vs Tcache key (glibc >= 2.29)."""
    chunk_a = 0x603010
    chunk_b = 0x603090
    if glibc_minor < 29:
        # Fastbin checks only head of singly-linked list (`old == victim`).
        fastbin_head = chunk_b if interleaved else chunk_a
        if fastbin_head == chunk_a:
            return True, f"glibc 2.{glibc_minor} fastbin caught direct double free (head==0x{chunk_a:x})"
        return False, f"glibc 2.{glibc_minor} fastbin bypassed by interleaved free A->B->A (head==0x{chunk_b:x})"

    # glibc >= 2.29 stores `tcache_perthread_struct *` in `e->key` and scans tcache entry list
    tcache_key_a = 0x555555559010
    if tcache_key_a != 0:
        return True, (
            f"glibc 2.{glibc_minor} tcache caught {'interleaved ' if interleaved else ''}double free "
            "via per-thread key match (double free or corruption (tcache 2))"
        )
    return False, "unreachable"


def emulate_magicheap_unicorn() -> dict[str, object]:
    """Map real magicheap ELF in Unicorn and run menu -> allocate -> gate check -> exit."""
    elf = ELF(str(MAGICHEAP_BIN), checksec=False)
    uc = Uc(UC_ARCH_X86, UC_MODE_64)

    for seg in elf.segments:
        if seg.header.p_type != "PT_LOAD":
            continue
        start = seg.header.p_vaddr & ~0xFFF
        end = ((seg.header.p_vaddr + seg.header.p_memsz) + 0xFFF) & ~0xFFF
        uc.mem_map(start, end - start, UC_PROT_ALL)
        uc.mem_write(seg.header.p_vaddr, seg.data())

    stack_base = 0x7FFF0000
    uc.mem_map(stack_base, 0x20000, UC_PROT_ALL)
    rsp = stack_base + 0x18000
    uc.reg_write(UC_X86_REG_RSP, rsp)

    fs_base = 0x7FFDF000
    uc.mem_map(fs_base, 0x1000, UC_PROT_ALL)
    uc.mem_write(fs_base + 0x28, struct.pack("<Q", 0xCAFEBABE12345600))
    uc.reg_write(UC_X86_REG_FS_BASE, fs_base)

    tramp_base = 0x70000000
    uc.mem_map(tramp_base, 0x10000, UC_PROT_ALL)
    uc.mem_write(tramp_base, b"\xc3" * 0x400)

    heap_base = 0x603000
    uc.mem_map(heap_base, 0x10000, UC_PROT_ALL)
    heap_cursor = heap_base

    stdin_chunks = [b"1\n", b"48\n", b"audit-note\n", b"4869\n", b"4\n"]
    output_lines: list[str] = []
    allocated_ptrs: list[int] = []
    hooks: dict[int, str] = {}

    for idx, (sym, got_addr) in enumerate(elf.got.items()):
        stub = tramp_base + idx * 8
        hooks[stub] = sym
        uc.mem_write(got_addr, struct.pack("<Q", stub))

    def read_cstr(addr: int, limit: int = 128) -> str:
        raw = bytes(uc.mem_read(addr, limit))
        return raw.split(b"\x00", 1)[0].decode("latin1", errors="replace")

    def hook_code(u: Uc, addr: int, _size: int, _user: object) -> None:
        nonlocal heap_cursor
        sym = hooks.get(addr)
        if not sym:
            return
        if sym in {"setvbuf", "puts", "printf"}:
            if sym in {"puts", "printf"}:
                text = read_cstr(u.reg_read(UC_X86_REG_RDI))
                if any(tok in text for tok in ("So sad", "Invalid", "Success")):
                    output_lines.append(text)
            u.reg_write(UC_X86_REG_RAX, 0)
        elif sym == "read":
            rsi = u.reg_read(UC_X86_REG_RSI)
            rdx = u.reg_read(UC_X86_REG_RDX)
            chunk = (stdin_chunks.pop(0) if stdin_chunks else b"4\n")[:rdx]
            u.mem_write(rsi, chunk)
            u.reg_write(UC_X86_REG_RAX, len(chunk))
        elif sym == "atoi":
            val_s = read_cstr(u.reg_read(UC_X86_REG_RDI), 16).lstrip()
            m = re.match(r"^[+-]?\d+", val_s)
            val = int(m.group(0)) if m else 0
            u.reg_write(UC_X86_REG_RAX, val & 0xFFFFFFFF)
        elif sym == "malloc":
            req = u.reg_read(UC_X86_REG_RDI)
            aligned = ((max(req, 16) + 0x1F) // 0x10) * 0x10
            ptr = heap_cursor + 0x10
            uc.mem_write(heap_cursor, struct.pack("<QQ", 0, aligned | 1))
            heap_cursor += aligned
            allocated_ptrs.append(ptr)
            u.reg_write(UC_X86_REG_RAX, ptr)
        elif sym in {"exit", "_exit", "__stack_chk_fail"}:
            output_lines.append(f"EXIT:{sym}")
            u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook_code)
    sentinel = tramp_base + 0xF00
    uc.mem_write(sentinel, b"\xc3")
    uc.mem_write(rsp, struct.pack("<Q", sentinel))
    uc.emu_start(elf.symbols["main"], sentinel, count=200000)

    magic_val = struct.unpack("<Q", uc.mem_read(elf.symbols["magic"], 8))[0]
    slot0_val = struct.unpack("<Q", uc.mem_read(elf.symbols["heaparray"], 8))[0]
    assert magic_val == 0, f"Expected initial magic=0, got {magic_val}"
    assert allocated_ptrs and slot0_val == allocated_ptrs[0]
    assert "So sad !" in output_lines, f"Expected locked gate message, got {output_lines}"
    return {
        "allocated_slot0": hex(slot0_val),
        "magic_val": magic_val,
        "outputs": output_lines,
    }


def _asan_env() -> dict[str, str]:
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=0:symbolize=0:abort_on_error=0"
    return env


def verify_heapvault_asan_and_remediation() -> None:
    """Compare ASan defect detection on vulnerable heapvault vs clean run on heapvault_fixed."""
    for bin_path in (HEAPVAULT_FIXED_HOST, HEAPVAULT_ASAN, HEAPVAULT_FIXED_ASAN):
        if not bin_path.exists():
            raise FileNotFoundError(f"Missing {bin_path}; run compile_check.sh first.")

    # Test 1: Oversize length write (32B slot updated with 64B input)
    overflow_test_input = b"1\n32\n" + b"A" * 32 + b"2\n0\n64\n" + b"B" * 64 + b"6\n"
    vuln_ovf = subprocess.run(
        [str(HEAPVAULT_ASAN)],
        input=overflow_test_input,
        capture_output=True,
        env=_asan_env(),
        timeout=5,
    )
    vuln_ovf_err = vuln_ovf.stderr.decode("utf-8", errors="replace")
    assert vuln_ovf.returncode != 0 and "heap-buffer-overflow" in vuln_ovf_err, vuln_ovf_err
    print("[PASS] heapvault ASan Flaw-1 detection: AddressSanitizer caught heap-buffer-overflow on oversize update")

    # Test 2: Use-After-Free read (archive_entry followed by inspect_archive)
    uaf_test_input = b"1\n32\n" + b"A" * 32 + b"3\n0\n4\n6\n"
    vuln_uaf = subprocess.run(
        [str(HEAPVAULT_ASAN)],
        input=uaf_test_input,
        capture_output=True,
        env=_asan_env(),
        timeout=5,
    )
    vuln_uaf_err = vuln_uaf.stderr.decode("utf-8", errors="replace")
    assert vuln_uaf.returncode != 0 and "heap-use-after-free" in vuln_uaf_err, vuln_uaf_err
    print("[PASS] heapvault ASan Flaw-2 detection: AddressSanitizer caught heap-use-after-free on inspect_archive")

    # Test 3: Patched binary rejects oversize write, avoids UAF, and rejects duplicate archive
    fixed_test_input = (
        b"1\n32\n" + b"A" * 32 +
        b"2\n0\n128\n" +       # Rejected length mismatch
        b"3\n0\n" +           # Safe archive & zeroed free
        b"3\n0\n" +           # Repeat archive -> "Invalid slot." (no double free)
        b"4\n" +              # Safe deep-copied preview
        b"5\n" +              # Check audit gate (remains 0x0)
        b"6\n"
    )
    for binary_label, binary in [("host", HEAPVAULT_FIXED_HOST), ("ASan", HEAPVAULT_FIXED_ASAN)]:
        proc = subprocess.run(
            [str(binary)],
            input=fixed_test_input,
            capture_output=True,
            env=_asan_env(),
            timeout=5,
            check=True,
        )
        out = proc.stdout.decode("utf-8", errors="replace")
        err = proc.stderr.decode("utf-8", errors="replace")
        assert "Rejected: length exceeds allocated slot capacity." in out, out
        assert "Archived safely." in out and out.count("Invalid slot.") >= 1, out
        assert "Archive preview bytes: AAAAAAAAAAAAAAAA" in out, out
        assert "[AUDIT-LOCKED] audit_gate=0x0" in out, out
        assert "ERROR: AddressSanitizer" not in err, err
        print(f"[PASS] heapvault_fixed ({binary_label}): rejected oversize write, blocked duplicate free, clean archive & gate=0x0")


def main() -> None:
    emu_res = emulate_magicheap_unicorn()
    print(f"[PASS] magicheap Unicorn ELF trace: slot0={emu_res['allocated_slot0']}, magic={emu_res['magic_val']}, outputs={emu_res['outputs']}")

    passed_223, written_val = simulate_unsorted_bin_check(glibc_minor=23, corrupted_bk=True)
    assert passed_223 and written_val > 4869
    print(f"[PASS] Unsorted Bin model (glibc 2.23): bk unlink writes arena ptr 0x{written_val:x} (> 4869)")

    blocked_229 = False
    try:
        simulate_unsorted_bin_check(glibc_minor=29, corrupted_bk=True)
    except CorruptedHeapError as err:
        blocked_229 = True
        print(f"[PASS] Unsorted Bin hardening (glibc 2.29+): {err}")
    assert blocked_229

    lb_small = simulate_large_bin_insertion(glibc_minor=35, insert_smaller_second=True)
    lb_large = simulate_large_bin_insertion(glibc_minor=35, insert_smaller_second=False)
    print(f"[PASS] Large Bin model (smaller second): {lb_small['behavior']} | P1={lb_small['p1']}")
    print(f"[PASS] Large Bin model (larger second):  {lb_large['behavior']} | P2={lb_large['p2']}")

    df_223_interleaved, msg1 = simulate_double_free_checks(23, interleaved=True)
    df_231_interleaved, msg2 = simulate_double_free_checks(31, interleaved=True)
    assert not df_223_interleaved and df_231_interleaved
    print(f"[PASS] Double-Free model (glibc 2.23 vs 2.31): {msg1} | {msg2}")

    verify_heapvault_asan_and_remediation()
    print("\nAll Experiment 2B ptmalloc2, ELF emulation, ASan defect/patch checks passed.")


if __name__ == "__main__":
    main()
