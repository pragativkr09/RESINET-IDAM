"""
RESINET-IDAM: Test Runner Module (tests/run_all_tests.py)
Executes the full pytest suite across data integrity, leakage prevention,
anomaly detection, deep learning, FastAPI security, Zero-Trust, and IAM.
"""

import sys
from pathlib import Path
import pytest


def run_tests() -> int:
    root = Path(__file__).resolve().parent.parent
    return pytest.main(["-v", str(root / "tests")])


if __name__ == "__main__":
    sys.exit(run_tests())
