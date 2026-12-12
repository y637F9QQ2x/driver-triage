"""KMDF tests.

* Function-table indices and ``WdfFunctionTableNumEntries``: the public KMDF
  headers (``src/publicinc/wdf/kmdf/<version>/wdffuncenum.h``) of Microsoft's
  MIT-licensed Windows-Driver-Frameworks project, from which
  ``driver_triage/core/wdf_functions.py`` is generated.
* ``WDF_BIND_INFO`` vectors: synthetic structures built here with ``struct``
  from the public ``WDF_BIND_INFO``/``WDF_BIND_INFO2`` definitions (``fxldr.h``
  of the same project) and natural alignment, with pointers filled in as a
  loader would relocate them.  No bytes of any compiled library are used.
* Config-structure callback offsets: from the public structure definitions.
"""

from __future__ import annotations

import struct

import pytest

from driver_triage.core import wdf as wdf_module
from driver_triage.core.errors import ParseError
from driver_triage.core.wdf import (
    KMDF_COMPONENT_NAME,
    KMDF_FUNCTION_COUNTS,
    MAX_FUNC_COUNT,
    WDF_BIND_INFO_EXTENDED_SIZE,
    WDF_BIND_INFO_LEGACY_SIZE,
    WDF_DRIVER_CONFIG_CALLBACKS,
    WDF_FILEOBJECT_CONFIG_CALLBACKS,
    WDF_FUNCTION_TABLE,
    WDF_IO_QUEUE_CONFIG_CALLBACKS,
    WdfBindInfo,
    WdfVersion,
    build_wdf_bind_info,
    callback_sources,
    find_utf16_string,
    kmdf_function_count,
    parse_wdf_bind_info,
    scan_wdf_bind_info,
    wdf_function_from_offset,
    wdf_function_index,
    wdf_function_name,
    wdf_functions_struct_definition,
    wdf_functions_symbol_name,
    wdf_table_offset,
    with_offset,
)
from driver_triage.core.wdf_functions import KMDF_FUNCTION_NAMES

#: (architecture, KMDF version) of the synthetic vectors; clients of KMDF 1.25 and later
#: carry the extended ``WDF_BIND_INFO2``.
BIND_CASES = [
    ("x64", "1.15"), ("x64", "1.23"), ("x64", "1.25"), ("x64", "1.33"),
    ("x86", "1.15"), ("x86", "1.23"), ("x86", "1.25"), ("x86", "1.33"),
    ("arm64", "1.15"), ("arm64", "1.33"),
]

IMAGE_BASE = {8: 0x140000000, 4: 0x10000}
COMPONENT_RVA = 0x3000
TABLE_RVA = 0x5000
#: RVAs of the five globals ``WDF_BIND_INFO2`` points at (MinimumVersionRequired,
#: ClientVersionHigherThanFramework, FuncCountPtr, StructCountPtr, StructTable).
EXTENDED_RVAS = (0x5010, 0x5018, 0x5020, 0x5028, 0x5030)


def _synthetic_bind_info(pointer_size: int, major: int, minor: int, base: int) -> bytes:
    """``WDF_BIND_INFO`` (``WDF_BIND_INFO2`` for KMDF >= 1.25) as a relocated image holds it:
    ``ULONG Size; PWCHAR Component; WDF_VERSION {ULONG Major, Minor, Build}; ULONG FuncCount;
    WDFFUNC* FuncTable; PVOID Module`` [+ five pointers], naturally aligned."""
    extended = minor >= 25
    pointer = "Q" if pointer_size == 8 else "I"
    pad = "4x" if pointer_size == 8 else ""      # Component is pointer-aligned
    layout = "<I" + pad + pointer + "IIII" + pointer + pointer + (pointer * 5 if extended else "")
    size = struct.calcsize(layout)
    values = [size, base + COMPONENT_RVA, major, minor, 0, KMDF_FUNCTION_COUNTS[(major, minor)],
              base + TABLE_RVA, 0]
    if extended:
        values.extend(base + rva for rva in EXTENDED_RVAS)
    return struct.pack(layout, *values)


@pytest.mark.parametrize("arch,version", BIND_CASES)
def test_bind_info_from_public_layout(arch, version):
    pointer_size = 4 if arch == "x86" else 8
    base = IMAGE_BASE[pointer_size]
    major, minor = (int(x) for x in version.split("."))
    data = _synthetic_bind_info(pointer_size, major, minor, base)
    expected_size = (WDF_BIND_INFO_EXTENDED_SIZE if minor >= 25 else WDF_BIND_INFO_LEGACY_SIZE)[pointer_size]
    assert len(data) == expected_size  # the public definition with natural alignment
    info = parse_wdf_bind_info(data, 0, pointer_size=pointer_size, image_base=base)
    assert info.version == WdfVersion(major, minor, 0)
    assert info.func_count == KMDF_FUNCTION_COUNTS[(major, minor)]
    assert info.func_table_rva == TABLE_RVA
    assert info.func_table_va == base + TABLE_RVA
    assert info.component_va == base + COMPONENT_RVA
    assert info.module_va == 0
    assert info.size == len(data)
    assert info.pointer_size == pointer_size
    assert info.is_extended == (minor >= 25)
    assert info.functions_symbol_name == f"WdfFunctions_{major:02d}{minor:03d}"
    assert info.known_function_count == info.func_count
    if info.is_extended:
        assert info.min_version_required_va == base + EXTENDED_RVAS[0]
        assert info.structures_va == base + EXTENDED_RVAS[-1]
    # build is the exact inverse of parse
    assert build_wdf_bind_info(info) == data


def test_bind_info_sizes():
    assert WDF_BIND_INFO_LEGACY_SIZE == {8: 0x30, 4: 0x20}
    assert WDF_BIND_INFO_EXTENDED_SIZE == {8: 0x58, 4: 0x34}


def _legacy_x64(**overrides) -> bytearray:
    fields = dict(size=0x30, component=0x140003000, major=1, minor=15, build=0, count=444,
                  table=0x140005000, module=0)
    fields.update(overrides)
    data = bytearray(0x30)
    data[0:4] = fields["size"].to_bytes(4, "little")
    data[8:16] = fields["component"].to_bytes(8, "little")
    data[0x10:0x14] = fields["major"].to_bytes(4, "little")
    data[0x14:0x18] = fields["minor"].to_bytes(4, "little")
    data[0x18:0x1C] = fields["build"].to_bytes(4, "little")
    data[0x1C:0x20] = fields["count"].to_bytes(4, "little")
    data[0x20:0x28] = fields["table"].to_bytes(8, "little")
    data[0x28:0x30] = fields["module"].to_bytes(8, "little")
    return data


@pytest.mark.parametrize("overrides", [
    dict(size=0x2C), dict(size=0x401), dict(size=0x32), dict(major=0), dict(major=3), dict(minor=256),
    dict(build=0x10000), dict(count=0), dict(count=MAX_FUNC_COUNT + 1), dict(component=0), dict(table=0),
])
def test_parse_rejects_implausible_fields(overrides):
    with pytest.raises(ParseError):
        parse_wdf_bind_info(bytes(_legacy_x64(**overrides)), pointer_size=8)


def test_parse_truncation_and_arguments():
    good = bytes(_legacy_x64())
    assert parse_wdf_bind_info(good, pointer_size=8).func_count == 444
    for cut in range(0, len(good)):
        with pytest.raises(ParseError):
            parse_wdf_bind_info(good[:cut], pointer_size=8)
    # Size claims the extended layout but the data stops after the legacy part
    with pytest.raises(ParseError):
        parse_wdf_bind_info(bytes(_legacy_x64(size=0x58)), pointer_size=8)
    with pytest.raises(ParseError):
        parse_wdf_bind_info(good, pointer_size=16)
    with pytest.raises(ParseError):
        parse_wdf_bind_info(good, -1, pointer_size=8)
    with pytest.raises(ParseError):
        parse_wdf_bind_info(good, 1000, pointer_size=8)
    with pytest.raises(ParseError):
        parse_wdf_bind_info("text", pointer_size=8)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        parse_wdf_bind_info(good, pointer_size=8, image_base=-1)


def test_parse_at_offset_and_future_size():
    blob = b"\xcc" * 8 + bytes(_legacy_x64(size=0x60)) + bytes(0x30)
    info = parse_wdf_bind_info(blob, 8, pointer_size=8, image_base=0x140000000)
    assert info.offset == 8 and info.size == 0x60 and info.is_extended
    assert info.func_table_rva == 0x5000


def test_rva_outside_image_is_none():
    info = parse_wdf_bind_info(bytes(_legacy_x64(table=0x1000)), pointer_size=8, image_base=0x140000000)
    assert info.func_table_rva is None
    info = parse_wdf_bind_info(bytes(_legacy_x64(table=0x240000000)), pointer_size=8, image_base=0x140000000)
    assert info.func_table_rva is None


def test_build_validation():
    info = parse_wdf_bind_info(bytes(_legacy_x64()), pointer_size=8)
    with pytest.raises(ParseError):
        build_wdf_bind_info("nope")  # type: ignore[arg-type]
    for bad in (dict(size=0x10), dict(size=0x31), dict(pointer_size=2), dict(component_va=-1),
                dict(min_version_required_va=1), dict(func_count=-1)):
        from dataclasses import replace
        with pytest.raises(ParseError):
            build_wdf_bind_info(replace(info, **bad))
    assert with_offset(info, 0x10).offset == 0x10
    with pytest.raises(ParseError):
        with_offset(info, -1)


def test_version_validation_and_text():
    assert str(WdfVersion(1, 15, 0)) == "1.15.0"
    assert WdfVersion(1, 33).short == "1.33"
    with pytest.raises(ParseError):
        WdfVersion(-1, 0)


def test_scan_by_component_reference():
    base = 0x140004000
    blob = bytearray(0x200)
    stub = _legacy_x64()
    blob[0x40:0x70] = stub
    blob[0x100:0x130] = _legacy_x64(component=0x140009999)  # different component: not reported
    hits = scan_wdf_bind_info(bytes(blob), base_va=base, pointer_size=8, component_va=0x140003000,
                              image_base=0x140000000)
    assert [h.offset for h in hits] == [0x40]
    assert hits[0].func_table_rva == 0x5000


def test_scan_requires_alignment_and_respects_limits():
    base = 0x140004000
    blob = bytearray(0x100)
    blob[0x44:0x74] = _legacy_x64()  # 4-aligned but not 8-aligned
    assert scan_wdf_bind_info(bytes(blob), base_va=base, pointer_size=8, component_va=0x140003000) == []
    assert scan_wdf_bind_info(bytes(blob), base_va=base + 4, pointer_size=8, component_va=0x140003000)[0].offset == 0x44
    many = bytes(_legacy_x64()) * 20
    assert len(scan_wdf_bind_info(many, base_va=0, pointer_size=8, max_results=3)) == 3
    with pytest.raises(ParseError):
        scan_wdf_bind_info(many, base_va=0, pointer_size=8, max_results=0)
    with pytest.raises(ParseError):
        scan_wdf_bind_info(many, base_va=-1, pointer_size=8)
    with pytest.raises(ParseError):
        scan_wdf_bind_info(many, base_va=0, pointer_size=8, component_va=0)


def test_scan_by_signature():
    blob = bytes(0x18) + bytes(_legacy_x64()) + bytes(0x10)
    hits = scan_wdf_bind_info(blob, base_va=0x1000, pointer_size=8)
    assert [h.offset for h in hits] == [0x18]


def test_find_utf16_string():
    data = b"\x00\x00" + "KmdfLibrary\0".encode("utf-16-le") + b"junk" + "KmdfLibrary\0".encode("utf-16-le")
    hits = find_utf16_string(data, KMDF_COMPONENT_NAME)
    assert hits == [2, 2 + 24 + 4]
    assert find_utf16_string(data, KMDF_COMPONENT_NAME, max_hits=1) == [2]
    assert find_utf16_string(b"K\0m\0d\0f\0", "Kmdf", terminated=False) == [0]
    assert find_utf16_string(b"nothing", "Kmdf") == []
    for bad in ("", 5, "x" * 2000):
        with pytest.raises(ParseError):
            find_utf16_string(data, bad)  # type: ignore[arg-type]


def _reference_hits(blob, needle, max_hits=16):
    hits, start = [], 0
    while len(hits) < max_hits:
        index = blob.find(needle, start)
        if index < 0:
            break
        hits.append(index)
        start = index + 2
    return hits


def _placements(size, needle, window):
    """Needle offsets around every window boundary of a buffer of ``size`` bytes."""
    offsets = {0, size - len(needle)}
    for boundary in range(window, size, window):
        offsets.update(boundary - len(needle) + k for k in range(len(needle) + 1))
    return sorted(o for o in offsets if 0 <= o <= size - len(needle))


@pytest.mark.parametrize("window", [64, None])  # a tiny window (exhaustive) and the real one
def test_windowed_find_equals_one_whole_buffer_find(window, monkeypatch):
    if window is not None:
        monkeypatch.setattr(wdf_module, "SEARCH_WINDOW", window)
    window = wdf_module.SEARCH_WINDOW
    needle = (KMDF_COMPONENT_NAME + "\0").encode("utf-16-le")
    size = 3 * window
    for offset in _placements(size, needle, window):
        buf = bytearray(b"\xAA" * size)
        buf[offset:offset + len(needle)] = needle
        blob = bytes(buf)
        for start in (0, 1, max(0, offset - 1), offset, offset + 1, size - 1, size, size + 5):
            assert wdf_module._find(blob, needle, start) == blob.find(needle, start), (offset, start)
        assert find_utf16_string(blob, KMDF_COMPONENT_NAME) == _reference_hits(blob, needle) == [offset]
    twice = bytearray(b"\xAA" * size)
    for offset in (window - 4, 2 * window + 2):
        twice[offset:offset + len(needle)] = needle
    assert find_utf16_string(bytes(twice), KMDF_COMPONENT_NAME) == [window - 4, 2 * window + 2]


def test_windowed_find_polls_check_between_windows(monkeypatch):
    monkeypatch.setattr(wdf_module, "SEARCH_WINDOW", 1024)
    blob = bytes(4 * 1024 + 10)
    polls = []
    assert find_utf16_string(blob, KMDF_COMPONENT_NAME, check=lambda: polls.append(1)) == []
    assert len(polls) == 4  # after each full window that held no match

    class Stop(Exception):
        pass

    def stop():
        raise Stop()

    with pytest.raises(Stop):
        find_utf16_string(blob, KMDF_COMPONENT_NAME, check=stop)
    with pytest.raises(Stop):
        scan_wdf_bind_info(blob, base_va=0, pointer_size=8, check=stop)
    assert find_utf16_string(blob[:100], KMDF_COMPONENT_NAME, check=stop) == []  # one window: never polled


#: ``<Name>TableIndex`` values of the public KMDF headers.
HEADER_INDICES = {
    "WdfDriverCreate": 116, "WdfDeviceCreate": 75, "WdfIoQueueCreate": 152, "WdfDeviceCreateSymbolicLink": 80,
    "WdfRequestRetrieveInputBuffer": 269, "WdfRequestComplete": 263, "WdfChildListCreate": 0,
    "WdfDeviceSetDeviceInterfaceStateEx": 457,
}


def test_function_table_matches_header_indices():
    assert len(WDF_FUNCTION_TABLE) == 458 == KMDF_FUNCTION_COUNTS[(1, 33)]
    for name, index in HEADER_INDICES.items():
        assert WDF_FUNCTION_TABLE[index] == name
        assert wdf_function_index(name) == index
        assert wdf_function_name(index) == name
    assert tuple(WDF_FUNCTION_TABLE[i] for i in range(len(WDF_FUNCTION_TABLE))) == KMDF_FUNCTION_NAMES
    assert len(set(KMDF_FUNCTION_NAMES)) == len(KMDF_FUNCTION_NAMES)
    assert all(name.startswith("Wdf") for name in KMDF_FUNCTION_NAMES)


def test_function_counts_per_version():
    assert KMDF_FUNCTION_COUNTS == {
        (1, 15): 444, (1, 17): 444, (1, 19): 446, (1, 21): 448, (1, 23): 451,
        (1, 25): 453, (1, 27): 453, (1, 31): 458, (1, 33): 458,
    }
    assert kmdf_function_count(1, 15) == 444
    assert kmdf_function_count(1, 9) is None
    # newer versions are not in the open-source headers the table comes from: the image's own FuncCount is used
    assert kmdf_function_count(1, 35) is None


def test_offsets_and_lookup_helpers():
    assert wdf_table_offset("WdfDeviceCreate") == 0x258
    assert wdf_table_offset("WdfDriverCreate") == 0x3A0
    assert wdf_table_offset("WdfIoQueueCreate") == 0x4C0
    assert wdf_table_offset("WdfDeviceCreate", 4) == 0x12C
    assert wdf_function_from_offset(0x258) == "WdfDeviceCreate"
    assert wdf_function_from_offset(0x12C, 4) == "WdfDeviceCreate"
    assert wdf_function_from_offset(0x259) is None
    assert wdf_function_from_offset(0x258, 8, func_count=75) is None
    assert wdf_function_from_offset(0x258, 8, func_count=76) == "WdfDeviceCreate"
    assert wdf_function_from_offset(458 * 8) is None
    assert wdf_function_from_offset(-8) is None
    assert wdf_function_from_offset(8, 3) is None
    assert wdf_function_from_offset(True) is None
    assert wdf_function_name(-1) is None and wdf_function_name("1") is None
    assert wdf_function_index(5) is None and wdf_function_index("WdfNope") is None
    with pytest.raises(ParseError):
        wdf_table_offset("WdfNope")
    with pytest.raises(ParseError):
        wdf_table_offset("WdfDeviceCreate", 2)


def test_symbol_names():
    assert wdf_functions_symbol_name(WdfVersion(1, 15)) == "WdfFunctions_01015"
    assert wdf_functions_symbol_name((1, 35)) == "WdfFunctions_01035"
    assert wdf_functions_symbol_name((1, 9)) == "WdfFunctions_01009"
    with pytest.raises(ParseError):
        wdf_functions_symbol_name((100, 1))


def test_struct_definition():
    text = wdf_functions_struct_definition(3)
    assert text.splitlines() == [
        "struct WDFFUNCTIONS", "{", "    void* WdfChildListCreate;", "    void* WdfChildListGetDevice;",
        "    void* WdfChildListRetrievePdo;", "};",
    ]
    full = wdf_functions_struct_definition()
    assert full.count("void*") == 458
    assert "void* WdfUnknownFunction460;" in wdf_functions_struct_definition(461)
    with pytest.raises(ParseError):
        wdf_functions_struct_definition(0)
    with pytest.raises(ParseError):
        wdf_functions_struct_definition(1, "bad name")


def test_config_callback_offsets_match_the_public_definitions():
    assert dict(WDF_IO_QUEUE_CONFIG_CALLBACKS[8]) == {
        "EvtIoDefault": 0x10, "EvtIoRead": 0x18, "EvtIoWrite": 0x20, "EvtIoDeviceControl": 0x28,
        "EvtIoInternalDeviceControl": 0x30, "EvtIoStop": 0x38, "EvtIoResume": 0x40, "EvtIoCanceledOnQueue": 0x48,
    }
    assert dict(WDF_IO_QUEUE_CONFIG_CALLBACKS[4]) == {
        "EvtIoDefault": 0x10, "EvtIoRead": 0x14, "EvtIoWrite": 0x18, "EvtIoDeviceControl": 0x1C,
        "EvtIoInternalDeviceControl": 0x20, "EvtIoStop": 0x24, "EvtIoResume": 0x28, "EvtIoCanceledOnQueue": 0x2C,
    }
    assert dict(WDF_DRIVER_CONFIG_CALLBACKS[8]) == {"EvtDriverDeviceAdd": 0x08, "EvtDriverUnload": 0x10}
    assert dict(WDF_DRIVER_CONFIG_CALLBACKS[4]) == {"EvtDriverDeviceAdd": 0x04, "EvtDriverUnload": 0x08}
    assert dict(WDF_FILEOBJECT_CONFIG_CALLBACKS[8]) == {
        "EvtDeviceFileCreate": 0x08, "EvtFileClose": 0x10, "EvtFileCleanup": 0x18}
    assert dict(WDF_FILEOBJECT_CONFIG_CALLBACKS[4]) == {
        "EvtDeviceFileCreate": 0x04, "EvtFileClose": 0x08, "EvtFileCleanup": 0x0C}


def test_callback_sources_parameter_positions():
    sources = {s.function: s for s in callback_sources(8)}
    # PFN_WDFDRIVERCREATE(DriverGlobals, DriverObject, RegistryPath, DriverAttributes, DriverConfig, Driver)
    assert sources["WdfDriverCreate"].param_index == 4
    # PFN_WDFIOQUEUECREATE(DriverGlobals, Device, Config, QueueAttributes, Queue)
    assert sources["WdfIoQueueCreate"].param_index == 2
    assert sources["WdfDeviceInitSetFileObjectConfig"].param_index == 2
    assert sources["WdfDeviceInitSetIoInCallerContextCallback"].direct_name == "EvtIoInCallerContext"
    assert all(s.function in WDF_FUNCTION_TABLE.values() for s in sources.values())
    with pytest.raises(ParseError):
        callback_sources(2)


def test_bindinfo_properties():
    info = WdfBindInfo(WdfVersion(1, 99), 5000, None, 0x30, 8, 1, 2)
    assert info.known_function_count is None
    assert info.usable_function_count == len(KMDF_FUNCTION_NAMES)
    assert not info.is_extended
    # a version newer than those headers is named as far as its own FuncCount and the table reach
    newer = WdfBindInfo(WdfVersion(1, 35), 458, None, 0x58, 8, 1, 2, min_version_required_va=3)
    assert newer.known_function_count is None and newer.usable_function_count == 458 == len(KMDF_FUNCTION_NAMES)
