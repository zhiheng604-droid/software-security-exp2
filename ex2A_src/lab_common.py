"""Shared runtime helpers for Experiment 2A exploit scripts.

Centralizes runtime libc resolution, cross-platform guards, remote target
selection, and DRY_RUN verification across all 7 cases.
"""

from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

from pwn import ELF, context, process, remote


def resolve_libc_path(
    binary_path: Path,
    bundled_libc: Path,
    system_fallback: Path,
) -> Path:
    """Resolve the libc matching the active execution mode.

    Priority:
      1. Explicit LIBC_PATH environment override.
      2. Bundled challenge libc when REMOTE=host:port is specified.
      3. Host dynamic-linker libc resolved from the target ELF via ldd on Linux.
      4. Known system libc path if present, otherwise bundled_libc for offline analysis.
    """
    override = os.environ.get("LIBC_PATH", "").strip()
    if override:
        return Path(override)

    if os.environ.get("REMOTE", "").strip():
        return bundled_libc

    if platform.system() == "Linux":
        try:
            detected = ELF(str(binary_path), checksec=False).libc
            if detected is not None and detected.path:
                return Path(detected.path)
        except Exception:
            pass

    if system_fallback.exists():
        return system_fallback
    return bundled_libc


def open_target(
    binary_path: Path,
    *,
    workdir: Path,
    name: str,
    checks: dict[str, object] | None = None,
    timeout: float = 5.0,
):
    """Open a local Linux process, remote TCP target, or execute DRY_RUN checks."""
    if os.environ.get("DRY_RUN") == "1":
        summary = ", ".join(f"{k}={v}" for k, v in (checks or {}).items())
        print(f"[DRY_RUN] {name}: OK ({summary})")
        sys.exit(0)

    remote_spec = os.environ.get("REMOTE", "").strip()
    if remote_spec:
        if ":" not in remote_spec:
            raise SystemExit(f"Invalid REMOTE={remote_spec!r}; expected host:port")
        host, port_s = remote_spec.rsplit(":", 1)
        context.timeout = timeout
        return remote(host, int(port_s))

    if platform.system() != "Linux":
        raise SystemExit(
            f"{name} targets a Linux ELF binary and cannot execute natively on "
            f"{platform.system()}. Run on Linux (`bash run_all.sh`), pass REMOTE=host:port, "
            "set DRY_RUN=1 for payload checks, or run `bash run_emulation.sh` on macOS."
        )

    context.timeout = timeout
    return process(str(binary_path), cwd=str(workdir))
