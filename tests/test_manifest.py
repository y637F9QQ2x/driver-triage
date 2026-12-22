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
    assert MANIFEST["version"] == "1.0.3"
    assert re.fullmatch(r"\d+\.\d+\.\d+", MANIFEST["version"])
    assert MANIFEST["minimumbinaryninjaversion"] == 10601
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
    for entry in ("__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
                  "htmlcov/"):
        assert entry in lines


def test_readme_present():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.startswith("# Driver Triage")
    assert "MIT" in readme


INSTALL_SENTENCE = "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_install_instructions_are_the_suite_sentence():
    assert MANIFEST["installinstructions"] == {platform: INSTALL_SENTENCE for platform in MANIFEST["platforms"]}


def test_plugin_json_bytes_are_canonical():
    raw = (ROOT / "plugin.json").read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw
    assert raw.decode("utf-8") == json.dumps(MANIFEST, indent=2, ensure_ascii=False) + "\n"


def test_gitattributes_and_text_files_are_lf():
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    for name in ("LICENSE", "README.md", "plugin.json", "pyproject.toml", ".gitignore", "__init__.py"):
        raw = (ROOT / name).read_bytes()
        assert b"\r" not in raw and not raw.startswith(b"\xef\xbb\xbf"), name


def test_pyproject_header_and_coverage_gate():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert pyproject.splitlines()[0] == ("# Driver Triage is a Binary Ninja plugin, not an installable Python "
                                         "distribution.")
    assert "fail_under = 90" in pyproject and 'include = ["driver_triage/core/*"]' in pyproject
    assert 'source = ["driver_triage/core"]' in pyproject and "branch = true" in pyproject
    assert "show_missing = true" in pyproject


def test_ci_matrix_and_release_workflow():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()  # macOS runners are scarce: a cancelled job would fail the run
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    assert "coverage run -m pytest" in ci and "coverage report" in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release


AI_PHRASES = ("co-" + "authored-by", "generated " + "with", "cla" + "ude", "anth" + "ropic", "chat" + "gpt",
              "open" + "ai", "as an " + "ai", "language " + "model")
"""Spelled in pieces so that this file does not match itself."""


def test_readme_and_manifest_have_no_ai_wording():
    for name in ("README.md", "plugin.json", "pyproject.toml"):
        lowered = (ROOT / name).read_text(encoding="utf-8").lower()
        for phrase in AI_PHRASES:
            assert phrase not in lowered, f"{name} mentions {phrase!r}"


def test_longdescription_is_shown_instead_of_the_readme():
    """100+ characters make the Extension Manager show this text instead of README.md (whose
    relative links would break there): Markdown with Features and Usage, no relative links."""
    long = MANIFEST["longdescription"]
    assert 100 <= len(long) < 4000
    assert "\n## Features\n" in long and "\n## Usage\n" in long
    assert "Plugins > Driver Triage > Analyze Driver" in long and "`driver_triage.*`" in long
    for command in ("Show Last Report", "Export Report...", "Remove Annotations...", "Decode IOCTL Code...",
                    "Decode IOCTL Constants Here", "Comment IOCTL Constants Here"):
        assert command in long, command
    prose = re.sub(r"`[^`]*`", "", long)  # code spans such as `WdfFunctions[i](...)` are not links
    assert "](" not in prose and "Kazuma" not in long


def _section(readme: str, heading: str) -> str:
    start = readme.index(f"\n## {heading}\n")
    end = readme.find("\n## ", start + 1)
    return readme[start:] if end < 0 else readme[start:end]


PRIOR_ART = ("DriverBuddy", "Driver Buddy Reloaded", "win_driver_plugin", "WinIoCtlDecoder", "driveranalyzer",
             "IOCTL Resolver", "ida_kmdf", "IOCTLance", "!ioctldecode")


def test_readme_credits_prior_art_humbly():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    prior = _section(readme, "Prior art")
    flat = " ".join(prior.split())
    for name in PRIOR_ART:
        assert name in prior, name
    for license_name in ("MIT license", "PolyForm Noncommercial License 1.0.0", "BSD 3-Clause license", "GPL-3.0",
                         "declares no license"):
        assert license_name in flat, license_name
    assert ("No code from these projects is used; this implementation follows the public Windows Driver Kit "
            "documentation") in flat
    assert "not affiliated with or endorsed by" in flat and "grateful" in flat
    assert not re.findall(r"(?i)\b(first|only|best|better|faster|superior|outperform\w*|unlike)\b", prior)


def test_readme_license_section_and_byline():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.rstrip("\n").endswith("MIT, see [LICENSE](LICENSE).")
    assert "Kazuma Matsumoto" not in readme  # formal metadata only (LICENSE, plugin.json, pyproject)
    license_section = " ".join(_section(readme, "License").split())
    assert "Windows-Driver-Frameworks" in license_section and "windows-sys" in license_section
    assert "Copyright (c) 2015 Microsoft" in license_section and "Copyright (c) Microsoft Corporation" in license_section
    assert "driver_triage/core/PROVENANCE.md" in license_section


def test_readme_lists_every_setting_under_the_package_group():
    from driver_triage import plugin

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    settings = _section(readme, "Settings")
    for key, properties, _field in plugin._SETTINGS:
        assert f"| `driver_triage.{key}` | {str(properties['default']).lower()} |" in settings, key
    assert "`driverTriage.*`" in settings  # the migration of the 1.0.0 names is explained


#: Pieces of personal or machine paths no shipped file may contain (spelled in pieces so that
#: this file does not match itself).
PERSONAL_PATH_RE = re.compile("|".join([
    r"[A-Za-z]:[\\/]+" + "(?:" + "Users|Tools|Program Files|Documents and Settings" + ")",
    r"(?<![A-Za-z])/" + r"home/[\w.-]+", r"(?<![A-Za-z])/" + r"Users/[\w.-]+/", "h3l" + "lo",
]), re.I)


def _shipped_text_files():
    skip_dirs = {".git", "__pycache__", ".pytest_cache", "htmlcov"}
    for path in sorted(ROOT.rglob("*")):
        if path.is_file() and not skip_dirs & set(path.relative_to(ROOT).parts) and path.name != ".coverage":
            yield path


def test_no_personal_or_machine_paths_in_shipped_files():
    offenders = []
    for path in _shipped_text_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if PERSONAL_PATH_RE.search(text):
            offenders.append(path.relative_to(ROOT).as_posix())
    assert offenders == []


def test_readme_describes_the_scan_and_undo_accurately():
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "the view's non-code sections (data and read-only data) are scanned for such tables" in readme
    assert "read-only data is scanned for such tables" not in readme
    assert "the annotations of one run are one undo step" in readme
    assert "are undone separately" in readme and "all changes of one run are one undo step" not in readme
