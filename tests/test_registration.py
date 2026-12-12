"""Load the repository root ``__init__.py`` the way Binary Ninja does: as a package
with an arbitrary name (the plugin folder name), via importlib."""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_COMMANDS = {
    "Driver Triage\\Analyze Driver",
    "Driver Triage\\Show Last Report",
    "Driver Triage\\Decode IOCTL Code...",
    "Driver Triage\\Decode IOCTL Constants Here",
    "Driver Triage\\Export Report...",
    "Driver Triage\\Remove Annotations...",
    "Driver Triage\\Comment IOCTL Constants Here",
}


def _load_root(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "__init__.py",
                                                  submodule_search_locations=[str(REPO_ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _unload(name: str) -> None:
    for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
        del sys.modules[key]


def test_root_package_registers_commands_once_under_random_name():
    name = f"dt_plugin_{uuid.uuid4().hex}"
    try:
        _load_root(name)
        names = [record.name for record in bn.PluginCommand.registered]
        assert set(names) == EXPECTED_COMMANDS and len(names) == len(EXPECTED_COMMANDS)
        plugin = sys.modules[f"{name}.driver_triage.plugin"]
        assert plugin._REGISTERED is True
        plugin.register()  # second call is a no-op
        assert [record.name for record in bn.PluginCommand.registered] == names
        assert bn.Settings().contains("driver_triage.maxCallDepth")
        assert bn.Settings().contains("driverTriage.maxCallDepth")  # old name, kept readable
        assert f"{name}.driver_triage.core.ioctl" in sys.modules
    finally:
        _unload(name)


def test_relative_imports_only(monkeypatch):
    """Works even when the plain ``driver_triage`` package is not importable."""
    monkeypatch.setattr(sys, "path", [p for p in sys.path if Path(p).resolve() != REPO_ROOT.resolve()])
    saved = {k: v for k, v in sys.modules.items() if k == "driver_triage" or k.startswith("driver_triage.")}
    for key in saved:
        del sys.modules[key]
    name = f"dt_isolated_{uuid.uuid4().hex}"
    try:
        _load_root(name)
        assert "driver_triage" not in sys.modules
        assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)
    finally:
        _unload(name)
        sys.modules.update(saved)


def test_import_error_without_binaryninja_is_swallowed(monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # makes "import binaryninja" raise ImportError
    name = f"dt_nobn_{uuid.uuid4().hex}"
    try:
        module = _load_root(name)
        assert module is not None
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)
