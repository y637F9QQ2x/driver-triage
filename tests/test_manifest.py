"""plugin.json / LICENSE / packaging metadata checks (Binary Ninja plugin metadata v2)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import driver_triage

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))

REQUIRED_TYPES = {
    "pluginmetadataversion": int,
    "name": str,
    "author": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
VALID_PLATFORMS = {"Darwin", "Linux", "Windows"}

MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


@pytest.mark.parametrize("key,expected_type", sorted(REQUIRED_TYPES.items()))
def test_required_keys_and_types(key, expected_type):
    assert key in MANIFEST, key
    value = MANIFEST[key]
    assert isinstance(value, expected_type)
    if expected_type is int:
        assert not isinstance(value, bool)


def test_metadata_values():
    assert MANIFEST["pluginmetadataversion"] == 2
    assert MANIFEST["api"] == ["python3"]
    assert MANIFEST["type"] == ["helper"]
    assert set(MANIFEST["type"]) <= VALID_TYPES and MANIFEST["type"]
    assert MANIFEST["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(MANIFEST["installinstructions"]) == set(MANIFEST["platforms"]) <= VALID_PLATFORMS
    assert all(isinstance(v, str) for v in MANIFEST["installinstructions"].values())
    assert MANIFEST["version"] == "1.0.0"
    assert re.fullmatch(r"\d+\.\d+\.\d+", MANIFEST["version"])
    assert MANIFEST["minimumbinaryninjaversion"] == 10601
    assert MANIFEST["longdescription"] == ""
    assert MANIFEST["author"] == "Kazuma Matsumoto"
    assert MANIFEST["dependencies"] == {}
    assert MANIFEST["name"] == "Driver Triage"
    assert MANIFEST["description"] == "Recovers WDM/KMDF dispatch routines and IOCTL codes and flags IOCTL risks"
    assert 0 < len(MANIFEST["description"]) <= 80


def test_name_has_no_forbidden_words():
    lowered = MANIFEST["name"].lower()
    for word in ("binary ninja", "binja", "plugin", "extension"):
        assert word not in lowered


def test_license_block():
    lic = MANIFEST["license"]
    assert set(lic) == {"name", "text"} and lic["name"] == "MIT"
    assert lic["text"] == MIT_TEXT
    assert lic["text"] == (ROOT / "LICENSE").read_text(encoding="utf-8")


def test_license_file_is_exact_mit_text():
    assert (ROOT / "LICENSE").read_text(encoding="utf-8") == MIT_TEXT


def test_versions_agree():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{MANIFEST["version"]}"' in pyproject
    assert driver_triage.__version__ == MANIFEST["version"]


def test_pytest_configuration():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.pytest.ini_options]" in pyproject
    assert 'testpaths = ["tests"]' in pyproject
    assert 'addopts = "--import-mode=importlib -q"' in pyproject


def test_gitignore_entries():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    for entry in ("__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"):
        assert entry in lines


def test_readme_present():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.startswith("# Driver Triage")
    assert "MIT" in readme
