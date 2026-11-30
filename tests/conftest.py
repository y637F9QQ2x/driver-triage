"""Test bootstrap.

Runs before any test module is imported: removes a real ``binaryninja`` (if one
is importable on this machine) from ``sys.modules`` and puts the fake package
first on ``sys.path``, then exposes the repository root so ``driver_triage`` is
importable under ``--import-mode=importlib``.
"""

from __future__ import annotations

import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
FAKE_DIR = TESTS_DIR / "fake_binaryninja"


def _install_fake_binaryninja() -> None:
    for name in list(sys.modules):
        if name in ("binaryninja", "binaryninjaui") or name.startswith(("binaryninja.", "binaryninjaui.")):
            del sys.modules[name]
    fake = str(FAKE_DIR)
    while fake in sys.path:
        sys.path.remove(fake)
    sys.path.insert(0, fake)
    root = str(REPO_ROOT)
    if root not in sys.path:
        sys.path.insert(1, root)
    tests = str(TESTS_DIR)  # shared builders in tests/_samples.py
    if tests not in sys.path:
        sys.path.insert(2, tests)


_install_fake_binaryninja()

import binaryninja  # noqa: E402  (must come after the path manipulation above)
import pytest  # noqa: E402

if not getattr(binaryninja, "__fake__", False):  # pragma: no cover - safety net
    raise RuntimeError("the real binaryninja module leaked into the test run")


@pytest.fixture(autouse=True)
def _fresh_fake_state():
    """Every test starts with empty command/settings registries and logs."""
    binaryninja._reset()
    yield
    binaryninja._reset()


@pytest.fixture
def bn():
    return binaryninja
