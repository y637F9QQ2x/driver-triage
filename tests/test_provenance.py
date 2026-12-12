"""Provenance of the bundled name tables and the generator that builds them.

The generator is exercised on small synthetic source trees written here, so the
test needs neither network access nor the real sources.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

from driver_triage.core import ioctl_names, wdf_functions

ROOT = Path(__file__).resolve().parents[1]
PROVENANCE = ROOT / "driver_triage" / "core" / "PROVENANCE.md"
WDF_COMMIT = "b6191d9543441329154da32f7ab9bdd97228dd3c"


def _load_generator():
    spec = importlib.util.spec_from_file_location("dt_gen_tables", ROOT / "tools" / "gen_tables.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _import_generated(text: str, folder: Path) -> dict:
    """Import a generated module from a file, as the plugin would, and return its namespace."""
    path = folder / f"generated_{len(list(folder.glob('generated_*.py')))}.py"
    path.write_text(text, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return vars(module)


# ---------------------------------------------------------------- the shipped tables


def test_generated_modules_carry_their_source_notices():
    wdf_doc = " ".join(wdf_functions.__doc__.split())
    assert "Windows-Driver-Frameworks" in wdf_doc and "The MIT License (MIT)" in wdf_doc
    assert "Copyright (c) 2015 Microsoft" in wdf_doc and "Permission is hereby granted" in wdf_doc
    names_doc = " ".join(ioctl_names.__doc__.split())
    assert "windows-sys" in names_doc and f"crate {ioctl_names.SOURCE_VERSION}" in names_doc
    assert "Copyright (c) Microsoft Corporation." in names_doc and "Permission is hereby granted" in names_doc
    for doc in (wdf_doc, names_doc):
        assert "Windows Kits" not in doc and "devioctl.h" not in doc


def test_provenance_record_matches_the_tables():
    text = " ".join(PROVENANCE.read_text(encoding="utf-8").split())
    assert WDF_COMMIT in text and f"crate {ioctl_names.SOURCE_VERSION}" in text
    assert "Copyright (c) 2015 Microsoft" in text and "Copyright (c) Microsoft Corporation." in text
    assert f"({len(ioctl_names.DEVICE_TYPE_NAMES)})" in text
    assert f"({sum(len(v) for v in ioctl_names.DEVICE_TYPE_ALIASES.values())})" in text
    names = sum(len(v) for v in ioctl_names.KNOWN_IOCTL_NAMES.values())
    assert f"{names} names of {len(ioctl_names.KNOWN_IOCTL_NAMES)} codes" in text
    assert f"order ({len(wdf_functions.KMDF_FUNCTION_NAMES)} names)" in text
    versions = ", ".join(f"{major}.{minor}" for major, minor in sorted(wdf_functions.KMDF_FUNCTION_COUNTS))
    assert versions.replace(", 1.33", " and 1.33") in text


def test_shipped_tables_are_consistent():
    counts = wdf_functions.KMDF_FUNCTION_COUNTS
    assert max(counts.values()) == len(wdf_functions.KMDF_FUNCTION_NAMES) == 458
    assert all(name.startswith("Wdf") for name in wdf_functions.KMDF_FUNCTION_NAMES)
    assert all(0 < value < 0x8000 for value in ioctl_names.DEVICE_TYPE_NAMES)
    assert set(ioctl_names.DEVICE_TYPE_ALIASES) <= set(ioctl_names.DEVICE_TYPE_NAMES)
    for code, names in ioctl_names.KNOWN_IOCTL_NAMES.items():
        assert code >> 16 not in (0, 0xFFFF) and names == tuple(sorted(names))
        assert all(re.fullmatch(r"(?:IOCTL|FSCTL|SMART|OBSOLETE_IOCTL)_\w+", name) for name in names)


# ---------------------------------------------------------------- the generator


LICENSE_TEXT = "Example License\n\nCopyright (c) Example\n\nPermission is granted.\n"


def _wdf_tree(root: Path, versions: dict) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "LICENSE").write_text(LICENSE_TEXT, encoding="utf-8")
    for version, (names, count) in versions.items():
        folder = root / "src" / "publicinc" / "wdf" / "kmdf" / version
        folder.mkdir(parents=True)
        lines = ["typedef enum _WDFFUNCENUM {"]
        lines += [f"    {name}TableIndex = {index}," for index, name in enumerate(names)]
        lines += [f"    WdfFunctionTableNumEntries = {count},", "} WDFFUNCENUM;"]
        (folder / "wdffuncenum.h").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return root


def _crate(root: Path, modules: dict, version: str = "9.8.7") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text(f'[package]\nname = "windows-sys"\nversion = "{version}"\n\n[features]\n'
                                     'version = "not this one"\n', encoding="utf-8")
    (root / "license-mit").write_text("    " + LICENSE_TEXT.replace("\n", "\n    ").rstrip() + "\n",
                                      encoding="utf-8")
    for module, lines in modules.items():
        path = root / "src" / module
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return root


IOCTL_MODULE = "Windows/Win32/System/Ioctl/mod.rs"
OTHER_MODULE = "Windows/Wdk/System/SystemServices/mod.rs"


def test_generator_builds_the_kmdf_table(tmp_path):
    gen = _load_generator()
    wdf = _wdf_tree(tmp_path / "wdf", {"1.9": (["WdfAlpha", "WdfBeta"], 2),
                                       "1.11": (["WdfAlpha", "WdfBeta", "WdfGamma"], 3)})
    text = gen.render_wdf(wdf)
    module = _import_generated(text, tmp_path)
    assert module["KMDF_FUNCTION_NAMES"] == ("WdfAlpha", "WdfBeta", "WdfGamma")
    assert module["KMDF_FUNCTION_COUNTS"] == {(1, 9): 2, (1, 11): 3}
    assert "versions 1.9, 1.11" in text and "    Copyright (c) Example" in module["__doc__"]


@pytest.mark.parametrize("versions,message", [
    ({"1.1": (["WdfA", "WdfB"], 2), "1.2": (["WdfA", "WdfC", "WdfD"], 3)}, "is not a prefix"),
    ({"1.1": (["WdfA", "WdfB"], 3)}, "entry count mismatch"),
    ({}, "no wdffuncenum.h"),
])
def test_generator_rejects_inconsistent_kmdf_headers(tmp_path, versions, message):
    gen = _load_generator()
    wdf = _wdf_tree(tmp_path / "wdf", versions)
    (wdf / "src" / "publicinc" / "wdf" / "kmdf").mkdir(parents=True, exist_ok=True)
    with pytest.raises(SystemExit, match=message):
        gen.render_wdf(wdf)


def test_generator_rejects_malformed_enums(tmp_path):
    gen = _load_generator()
    header = tmp_path / "wdffuncenum.h"
    header.write_text("    WdfATableIndex = 0,\n    WdfBTableIndex = 2,\n    WdfFunctionTableNumEntries = 2,\n",
                      encoding="utf-8")
    with pytest.raises(SystemExit, match="non-contiguous"):
        gen.parse_funcenum(header)
    header.write_text("    WdfATableIndex = 0,\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="missing"):
        gen.parse_funcenum(header)


def test_generator_builds_the_ioctl_tables(tmp_path):
    gen = _load_generator()
    crate = _crate(tmp_path / "ws", {
        IOCTL_MODULE: [
            "pub const FILE_DEVICE_DISK: u32 = 7u32;",
            "pub const FILE_DEVICE_UNKNOWN: u32 = 34u32;",
            "pub const IOCTL_DISK_BASE: u32 = 7u32;",
            "pub const IOCTL_DISK_EXAMPLE: u32 = 458752u32;",
            "pub const IOCTL_DISK_ALIAS: u32 = 458752u32;",
            "pub const FSCTL_EXAMPLE: u32 = 589939u32;",
            "pub const IOCTL_TOO_SMALL: u32 = 4u32;",
            "pub const IOCTL_ALL_ONES: u32 = 4294967295u32;",
            "pub const IOCTL_SIGNATURE: windows_sys::core::PCSTR = windows_sys::core::s!(\"X\");",
            "pub const NOT_A_CODE: u32 = 2236419u32;",
        ],
        OTHER_MODULE: ["pub const FILE_DEVICE_SECURE_OPEN: u32 = 256u32;",  # a characteristic, not a type
                       "pub const SMART_EXAMPLE: u32 = 475264u32;"],
    })
    devices, aliases, codes = gen.ioctl_tables(crate)
    assert devices == {7: "FILE_DEVICE_DISK", 34: "FILE_DEVICE_UNKNOWN"}
    assert aliases == {7: ("IOCTL_DISK_BASE",)}
    assert codes == {0x70000: ("IOCTL_DISK_ALIAS", "IOCTL_DISK_EXAMPLE"), 0x74080: ("SMART_EXAMPLE",),
                     0x90073: ("FSCTL_EXAMPLE",)}
    module = _import_generated(gen.render_ioctl_names(crate), tmp_path)
    assert module["SOURCE_VERSION"] == "9.8.7" and module["KNOWN_IOCTL_NAMES"] == codes
    assert module["DEVICE_TYPE_NAMES"] == devices and module["DEVICE_TYPE_ALIASES"] == aliases
    assert "    Copyright (c) Example" in module["__doc__"]


def test_generator_rejects_conflicting_constants(tmp_path):
    gen = _load_generator()
    conflict = _crate(tmp_path / "a", {IOCTL_MODULE: ["pub const IOCTL_X: u32 = 65540u32;"],
                                       OTHER_MODULE: ["pub const IOCTL_X: u32 = 65544u32;"]})
    with pytest.raises(SystemExit, match="two values"):
        gen.ioctl_tables(conflict)
    twice = _crate(tmp_path / "b", {IOCTL_MODULE: ["pub const FILE_DEVICE_A: u32 = 7u32;",
                                                   "pub const FILE_DEVICE_B: u32 = 7u32;"]})
    with pytest.raises(SystemExit, match="is both"):
        gen.ioctl_tables(twice)
    no_version = _crate(tmp_path / "c", {IOCTL_MODULE: []})
    (no_version / "Cargo.toml").write_text("[package]\nname = \"windows-sys\"\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="no package version"):
        gen.render_ioctl_names(no_version)


def test_generator_write_and_check(tmp_path, monkeypatch, capsys):
    gen = _load_generator()
    wdf = _wdf_tree(tmp_path / "wdf", {"1.9": (["WdfAlpha"], 1)})
    crate = _crate(tmp_path / "ws", {IOCTL_MODULE: ["pub const FILE_DEVICE_DISK: u32 = 7u32;"]})
    monkeypatch.setattr(gen, "ROOT", tmp_path)
    monkeypatch.setattr(gen, "WDF_TARGET", tmp_path / "wdf_functions.py")
    monkeypatch.setattr(gen, "IOCTL_TARGET", tmp_path / "ioctl_names.py")
    arguments = ["--wdf", str(wdf), "--windows-sys", str(crate)]
    assert gen.main(arguments + ["--write"]) == 0
    assert gen.main(arguments + ["--check"]) == 0 and "up to date" in capsys.readouterr().out
    (tmp_path / "ioctl_names.py").write_text("stale\n", encoding="utf-8")
    assert gen.main(arguments + ["--check"]) == 1 and "ioctl_names.py is out of date" in capsys.readouterr().out
