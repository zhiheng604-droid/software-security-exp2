"""Top-level wrapper invoking ex2A_src/static_check.py without duplicating assertions."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent / "ex2A_src"
sys.path.insert(0, str(ROOT))
from static_check import run_checks

if __name__ == "__main__":
    run_checks(ROOT)
