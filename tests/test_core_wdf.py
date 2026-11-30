"""KMDF tests.

* Function-table indices: compiled ``<Name>TableIndex`` values (MSVC 14.51 on the
  WDK ``wdf/kmdf/1.15`` and ``1.35`` headers) and ``WdfFunctionTableNumEntries``
  of every installed KMDF header version.
* ``WDF_BIND_INFO`` vectors: the raw ``.data`` initialisers of ``WdfBindInfo`` and
  their relocation offsets/targets, extracted from the WDK ``WdfDriverEntry.lib``
  stubs (x64/x86/ARM64).  Relocations are applied here as a loader would.
* Config-structure callback offsets: ``offsetof`` from the same MSVC runs.
"""

from __future__ import annotations

import pytest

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

# (arch, version, raw initialiser hex, [(offset, relocation target)]) from WdfDriverEntry.lib
STUB_VECTORS = [
    ("x64", "1.15", "30000000000000000000000000000000010000000f00000000000000bc01000000000000000000000000000000000000",
     [(8, "Component"), (32, "WdfFunctions_01015")]),
    ("x64", "1.23", "30000000000000000000000000000000010000001700000000000000c301000000000000000000000000000000000000",
     [(8, "Component"), (32, "WdfFunctions_01023")]),
    ("x64", "1.25", "58000000000000000000000000000000010000001900000000000000c501" + "00" * 0x3A,
     [(8, "Component"), (32, "WdfFunctions_01025"), (48, "WdfMinimumVersionRequired"),
      (56, "WdfClientVersionHigherThanFramework"), (64, "WdfFunctionCount"), (72, "WdfStructureCount"),
      (80, "WdfStructures")]),
    ("x64", "1.33", "58000000000000000000000000000000010000002100000000000000ca01" + "00" * 0x3A,
     [(8, "Component"), (32, "WdfFunctions_01033"), (48, "WdfMinimumVersionRequired"),
      (56, "WdfClientVersionHigherThanFramework"), (64, "WdfFunctionCount"), (72, "WdfStructureCount"),
      (80, "WdfStructures")]),
    ("x64", "1.35", "58000000000000000000000000000000010000002300000000000000ca01" + "00" * 0x3A,
     [(8, "Component"), (32, "WdfFunctions_01035"), (48, "WdfMinimumVersionRequired"),
      (56, "WdfClientVersionHigherThanFramework"), (64, "WdfFunctionCount"), (72, "WdfStructureCount"),
      (80, "WdfStructures")]),
    ("x86", "1.15", "2000000000000000010000000f00000000000000bc0100000000000000000000",
     [(4, "Component"), (24, "WdfFunctions_01015")]),
    ("x86", "1.23", "2000000000000000010000001700000000000000c30100000000000000000000",
     [(4, "Component"), (24, "WdfFunctions_01023")]),
    ("x86", "1.25", "3400000000000000010000001900000000000000c501" + "00" * 0x1E,
     [(4, "Component"), (24, "WdfFunctions_01025"), (32, "WdfMinimumVersionRequired"),
      (36, "WdfClientVersionHigherThanFramework"), (40, "WdfFunctionCount"), (44, "WdfStructureCount"),
      (48, "WdfStructures")]),
    ("x86", "1.33", "3400000000000000010000002100000000000000ca01" + "00" * 0x1E,
     [(4, "Component"), (24, "WdfFunctions_01033"), (32, "WdfMinimumVersionRequired"),
      (36, "WdfClientVersionHigherThanFramework"), (40, "WdfFunctionCount"), (44, "WdfStructureCount"),
      (48, "WdfStructures")]),
    ("x86", "1.35", "3400000000000000010000002300000000000000ca01" + "00" * 0x1E,
     [(4, "Component"), (24, "WdfFunctions_01035"), (32, "WdfMinimumVersionRequired"),
      (36, "WdfClientVersionHigherThanFramework"), (40, "WdfFunctionCount"), (44, "WdfStructureCount"),
      (48, "WdfStructures")]),
    ("arm64", "1.15", "30000000000000000000000000000000010000000f00000000000000bc01000000000000000000000000000000000000",
     [(8, "Component"), (32, "WdfFunctions_01015")]),
    ("arm64", "1.35", "58000000000000000000000000000000010000002300000000000000ca01" + "00" * 0x3A,
     [(8, "Component"), (32, "WdfFunctions_01035"), (48, "WdfMinimumVersionRequired"),
      (56, "WdfClientVersionHigherThanFramework"), (64, "WdfFunctionCount"), (72, "WdfStructureCount"),
      (80, "WdfStructures")]),
]

IMAGE_BASE = {8: 0x140000000, 4: 0x10000}
TARGETS = {
    "Component": 0x3000, "WdfMinimumVersionRequired": 0x5010, "WdfClientVersionHigherThanFramework": 0x5018,
    "WdfFunctionCount": 0x5020, "WdfStructureCount": 0x5028, "WdfStructures": 0x5030,
}


def _relocate(raw: bytes, relocs, pointer_size: int, base: int) -> bytes:
    data = bytearray(raw)
    for offset, target in relocs:
        rva = 0x5000 if target.startswith("WdfFunctions_") else TARGETS[target]
        data[offset:offset + pointer_size] = (base + rva).to_bytes(pointer_size, "little")
    return bytes(data)


@pytest.mark.parametrize("arch,version,raw_hex,relocs", STUB_VECTORS)
def test_bind_info_from_wdk_stub_vectors(arch, version, raw_hex, relocs):
    pointer_size = 4 if arch == "x86" else 8
    base = IMAGE_BASE[pointer_size]
    raw = bytes.fromhex(raw_hex)
    major, minor = (int(x) for x in version.split("."))
    assert len(raw) == raw[0]  # Size == sizeof(WDF_BIND_INFO) as compiled
    data = _relocate(raw, relocs, pointer_size, base)
    info = parse_wdf_bind_info(data, 0, pointer_size=pointer_size, image_base=base)
    assert info.version == WdfVersion(major, minor, 0)
    assert info.func_count == KMDF_FUNCTION_COUNTS[(major, minor)]
    assert info.func_table_rva == 0x5000
    assert info.func_table_va == base + 0x5000
    assert info.component_va == base + 0x3000
    assert info.module_va == 0
    assert info.size == len(raw)
    assert info.pointer_size == pointer_size
    assert info.is_extended == (minor >= 25)
    expected_symbol = [t for _, t in relocs if t.startswith("WdfFunctions_")][0]
    assert info.functions_symbol_name == expected_symbol
    assert info.known_function_count == info.func_count
    if info.is_extended:
        assert info.min_version_required_va == base + 0x5010
        assert info.structures_va == base + 0x5030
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


COMPILED_INDICES = {
    "WdfDriverCreate": 116, "WdfDeviceCreate": 75, "WdfIoQueueCreate": 152, "WdfDeviceCreateSymbolicLink": 80,
    "WdfRequestRetrieveInputBuffer": 269, "WdfRequestComplete": 263, "WdfChildListCreate": 0,
    "WdfDeviceSetDeviceInterfaceStateEx": 457,
}


def test_function_table_matches_compiled_indices():
    assert len(WDF_FUNCTION_TABLE) == 458 == KMDF_FUNCTION_COUNTS[(1, 35)]
    for name, index in COMPILED_INDICES.items():
        assert WDF_FUNCTION_TABLE[index] == name
        assert wdf_function_index(name) == index
        assert wdf_function_name(index) == name
    assert tuple(WDF_FUNCTION_TABLE[i] for i in range(len(WDF_FUNCTION_TABLE))) == KMDF_FUNCTION_NAMES
    assert len(set(KMDF_FUNCTION_NAMES)) == len(KMDF_FUNCTION_NAMES)
    assert all(name.startswith("Wdf") for name in KMDF_FUNCTION_NAMES)


def test_function_counts_per_version():
    assert KMDF_FUNCTION_COUNTS == {
        (1, 15): 444, (1, 17): 444, (1, 19): 446, (1, 21): 448, (1, 23): 451,
        (1, 25): 453, (1, 27): 453, (1, 31): 458, (1, 33): 458, (1, 35): 458,
    }
    assert kmdf_function_count(1, 15) == 444
    assert kmdf_function_count(1, 9) is None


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


def test_config_callback_offsets_match_msvc():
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
