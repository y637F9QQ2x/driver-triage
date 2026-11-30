"""Opt-in integration test against the real Binary Ninja API and real driver binaries.

The unit tests in ``tests/`` run against a stub of the Binary Ninja API.  This
test runs :func:`driver_triage.bn_adapter.analyze_view` on real drivers with a
real Binary Ninja (a licence that allows headless use is required) and compares
the result with a manifest of known answers::

    set DRIVER_TRIAGE_BN_PYTHON=C:\\Program Files\\Vector35\\BinaryNinja\\python
    set DRIVER_TRIAGE_SAMPLES=C:\\samples\\manifest.json
    python -m pytest integration -v

``manifest.json`` lists drivers built from the WDK samples (for example the WDM
``ioctl`` sample, KMDF ``nonpnp`` and ``echo`` for x64, x86 and ARM64, with and
without ``/guard:cf``) and what must be recovered from each::

    [{"path": "sioctl.sys", "model": "WDM",
      "dispatch": {"14": "SioctlDeviceControl"},
      "callbacks": ["EvtIoDeviceControl"],
      "ioctls": ["0x9C402410", "0x9C402411"],
      "exposure": "world"}]

Every key except ``path`` is optional; ``dispatch`` maps IRP_MJ numbers to the
expected handler name or ``0x`` address, ``ioctls`` must all be found.  The test
is skipped when either variable is unset or the API cannot load binaries.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BN_PYTHON = os.environ.get("DRIVER_TRIAGE_BN_PYTHON", "")
MANIFEST = os.environ.get("DRIVER_TRIAGE_SAMPLES", "")


def _samples():
    if not MANIFEST or not Path(MANIFEST).is_file():
        return []
    entries = json.loads(Path(MANIFEST).read_text(encoding="utf-8"))
    return [entry for entry in entries if isinstance(entry, dict) and "path" in entry]


@pytest.fixture(scope="module")
def binaryninja_api():
    if not BN_PYTHON:
        pytest.skip("DRIVER_TRIAGE_BN_PYTHON is not set")
    sys.path.insert(0, BN_PYTHON)
    sys.path.insert(0, str(ROOT))
    try:
        import binaryninja
    except ImportError as exc:
        pytest.skip(f"binaryninja is not importable: {exc}")
    if getattr(binaryninja, "__fake__", False):
        pytest.skip("the test stub of binaryninja is loaded; run this directory on its own")
    return binaryninja


@pytest.mark.parametrize("sample", _samples() or [pytest.param(None, marks=pytest.mark.skip(
    reason="DRIVER_TRIAGE_SAMPLES is not set or empty"))], ids=lambda s: Path(s["path"]).name if s else "none")
def test_known_answers(binaryninja_api, sample):
    from driver_triage.bn_adapter import analyze_view

    path = Path(MANIFEST).parent / sample["path"]
    try:
        view = binaryninja_api.load(str(path))
    except Exception as exc:  # licence without headless support, unsupported file
        pytest.skip(f"Binary Ninja cannot load {path}: {exc}")
    if view is None:
        pytest.skip(f"Binary Ninja cannot load {path}")
    try:
        report = analyze_view(view)
    finally:
        view.file.close()
    if "model" in sample:
        assert report.driver_model == sample["model"]
    names = {h.address: h.name for h in report.handlers}
    for major, expected in sample.get("dispatch", {}).items():
        handler = report.dispatch.handler_for(int(major))
        assert handler is not None, f"IRP major {major} not recovered"
        if expected.startswith("0x"):
            assert handler == int(expected, 16)
        else:
            assert expected in (names.get(handler, ""), _symbol(binaryninja_api, path, handler))
    recovered = {cb.name for cb in report.callbacks}
    assert set(sample.get("callbacks", [])) <= recovered
    codes = {site.code for site in report.ioctls}
    missing = {int(code, 16) for code in sample.get("ioctls", [])} - codes
    assert not missing, f"IOCTL codes not recovered: {sorted(hex(c) for c in missing)}"
    if "exposure" in sample:
        assert report.exposure is not None and report.exposure.level == sample["exposure"]


def _symbol(api, path, address):
    view = api.load(str(path))
    try:
        func = view.get_function_at(address)
        return func.name if func is not None else ""
    finally:
        view.file.close()
