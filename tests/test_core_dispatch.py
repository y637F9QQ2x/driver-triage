"""DRIVER_OBJECT layout tests.

Expected values: the documented ``IRP_MJ_*`` codes (as also published in
Microsoft's MIT-licensed windows-sys crate); ``DRIVER_OBJECT`` offsets are
computed here from the public structure definition with natural alignment
(AMD64 and x86), and the other offsets follow from the public ``IRP`` and
``IO_STACK_LOCATION`` definitions.
"""

from __future__ import annotations

import pytest

from driver_triage.core.dispatch import (
    IRP_LAYOUT_X64,
    IRP_LAYOUT_X86,
    IRP_MJ_DEVICE_CONTROL,
    IRP_MJ_MAXIMUM_FUNCTION,
    LAYOUT_X64,
    LAYOUT_X86,
    MAJOR_FUNCTION_OFFSETS,
    MAJOR_FUNCTION_SHORT_NAMES,
    MAJOR_FUNCTION_TABLE,
    DispatchTable,
    DriverObjectStore,
    build_dispatch_table,
    classify_driver_object_offset,
    driver_object_layout,
    irp_layout,
    layout_for_arch,
    major_function_index,
    major_function_name,
    major_function_offset,
    majors_from_mapping,
    suggest_handler_name,
)
from driver_triage.core.errors import ParseError

DOCUMENTED_IRP_MJ = {
    "IRP_MJ_CREATE": 0x00, "IRP_MJ_CREATE_NAMED_PIPE": 0x01, "IRP_MJ_CLOSE": 0x02, "IRP_MJ_READ": 0x03,
    "IRP_MJ_WRITE": 0x04, "IRP_MJ_QUERY_INFORMATION": 0x05, "IRP_MJ_SET_INFORMATION": 0x06,
    "IRP_MJ_QUERY_EA": 0x07, "IRP_MJ_SET_EA": 0x08, "IRP_MJ_FLUSH_BUFFERS": 0x09,
    "IRP_MJ_QUERY_VOLUME_INFORMATION": 0x0A, "IRP_MJ_SET_VOLUME_INFORMATION": 0x0B,
    "IRP_MJ_DIRECTORY_CONTROL": 0x0C, "IRP_MJ_FILE_SYSTEM_CONTROL": 0x0D, "IRP_MJ_DEVICE_CONTROL": 0x0E,
    "IRP_MJ_INTERNAL_DEVICE_CONTROL": 0x0F, "IRP_MJ_SHUTDOWN": 0x10, "IRP_MJ_LOCK_CONTROL": 0x11,
    "IRP_MJ_CLEANUP": 0x12, "IRP_MJ_CREATE_MAILSLOT": 0x13, "IRP_MJ_QUERY_SECURITY": 0x14,
    "IRP_MJ_SET_SECURITY": 0x15, "IRP_MJ_POWER": 0x16, "IRP_MJ_SYSTEM_CONTROL": 0x17,
    "IRP_MJ_DEVICE_CHANGE": 0x18, "IRP_MJ_QUERY_QUOTA": 0x19, "IRP_MJ_SET_QUOTA": 0x1A, "IRP_MJ_PNP": 0x1B,
}

#: The public ``DRIVER_OBJECT`` definition: (member, kind); "ptr" is a pointer, "ustr" a
#: ``UNICODE_STRING`` (USHORT Length, USHORT MaximumLength, PWSTR Buffer).
DRIVER_OBJECT_MEMBERS = (
    ("Type", "i16"), ("Size", "i16"), ("DeviceObject", "ptr"), ("Flags", "u32"), ("DriverStart", "ptr"),
    ("DriverSize", "u32"), ("DriverSection", "ptr"), ("DriverExtension", "ptr"), ("DriverName", "ustr"),
    ("HardwareDatabase", "ptr"), ("FastIoDispatch", "ptr"), ("DriverInit", "ptr"), ("DriverStartIo", "ptr"),
    ("DriverUnload", "ptr"), ("MajorFunction", "ptr28"),
)


def _natural_offsets(members, pointer_size):
    """``{member: offset}`` and the structure size under natural alignment."""
    sizes = {"i16": (2, 2), "u32": (4, 4), "ptr": (pointer_size, pointer_size),
             "ustr": (2 * pointer_size, pointer_size), "ptr28": (28 * pointer_size, pointer_size)}
    offsets, position = {}, 0
    for name, kind in members:
        size, align = sizes[kind]
        position = (position + align - 1) // align * align
        offsets[name] = position
        position += size
    return offsets, (position + pointer_size - 1) // pointer_size * pointer_size


def test_driver_object_offsets_follow_the_public_definition():
    for layout in (LAYOUT_X64, LAYOUT_X86):
        offsets, size = _natural_offsets(DRIVER_OBJECT_MEMBERS, layout.pointer_size)
        assert layout.major_function == offsets.pop("MajorFunction") and layout.size == size
        for name, offset in offsets.items():
            assert layout.offset_of(name) == offset, name


# offsetof(DRIVER_OBJECT, X) for (AMD64, x86)
DRIVER_OBJECT_OFFSETS = {
    "DeviceObject": (0x08, 0x04), "Flags": (0x10, 0x08), "DriverStart": (0x18, 0x0C), "DriverSize": (0x20, 0x10),
    "DriverSection": (0x28, 0x14), "DriverExtension": (0x30, 0x18), "DriverName": (0x38, 0x1C),
    "HardwareDatabase": (0x48, 0x24), "FastIoDispatch": (0x50, 0x28), "DriverInit": (0x58, 0x2C),
    "DriverStartIo": (0x60, 0x30), "DriverUnload": (0x68, 0x34),
}


def test_major_function_table_matches_the_documented_codes():
    assert MAJOR_FUNCTION_TABLE == {v: k for k, v in DOCUMENTED_IRP_MJ.items()}
    assert len(MAJOR_FUNCTION_TABLE) == IRP_MJ_MAXIMUM_FUNCTION + 1 == 28
    assert MAJOR_FUNCTION_TABLE[0] == "IRP_MJ_CREATE"
    assert MAJOR_FUNCTION_TABLE[14] == "IRP_MJ_DEVICE_CONTROL"
    assert MAJOR_FUNCTION_TABLE[27] == "IRP_MJ_PNP"
    assert MAJOR_FUNCTION_SHORT_NAMES[0] == "CREATE"
    assert MAJOR_FUNCTION_SHORT_NAMES[1] == "CREATE_NAMED_PIPE"
    assert MAJOR_FUNCTION_SHORT_NAMES[2] == "CLOSE"
    assert MAJOR_FUNCTION_SHORT_NAMES[14] == "DEVICE_CONTROL"
    assert MAJOR_FUNCTION_SHORT_NAMES[27] == "PNP"


def test_driver_object_layouts():
    assert MAJOR_FUNCTION_OFFSETS == {"x64": 0x70, "x86": 0x38}
    assert (LAYOUT_X64.major_function, LAYOUT_X86.major_function) == (0x70, 0x38)
    assert (LAYOUT_X64.size, LAYOUT_X86.size) == (0x150, 0xA8)
    assert (LAYOUT_X64.extension_add_device, LAYOUT_X86.extension_add_device) == (0x08, 0x04)
    for name, (x64, x86) in DRIVER_OBJECT_OFFSETS.items():
        assert LAYOUT_X64.offset_of(name) == x64, name
        assert LAYOUT_X86.offset_of(name) == x86, name
    # MajorFunction is the last member: size == offset + 28 pointers
    assert LAYOUT_X64.major_function + 28 * 8 == LAYOUT_X64.size
    assert LAYOUT_X86.major_function + 28 * 4 == LAYOUT_X86.size
    with pytest.raises(KeyError):
        LAYOUT_X64.offset_of("NoSuchField")


def test_irp_layouts():
    assert IRP_LAYOUT_X64.irp_user_buffer == 0x70 and IRP_LAYOUT_X86.irp_user_buffer == 0x3C
    assert IRP_LAYOUT_X64.irp_system_buffer == 0x18 and IRP_LAYOUT_X86.irp_system_buffer == 0x0C
    assert IRP_LAYOUT_X64.irp_mdl_address == 0x08 and IRP_LAYOUT_X86.irp_mdl_address == 0x04
    assert IRP_LAYOUT_X64.irp_requestor_mode == 0x40 and IRP_LAYOUT_X86.irp_requestor_mode == 0x20
    assert IRP_LAYOUT_X64.irp_current_stack_location == 0xB8 and IRP_LAYOUT_X86.irp_current_stack_location == 0x60
    assert IRP_LAYOUT_X64.iosl_io_control_code == 0x18 and IRP_LAYOUT_X86.iosl_io_control_code == 0x0C
    assert IRP_LAYOUT_X64.iosl_type3_input_buffer == 0x20 and IRP_LAYOUT_X86.iosl_type3_input_buffer == 0x10
    assert IRP_LAYOUT_X64.iosl_input_buffer_length == 0x10 and IRP_LAYOUT_X86.iosl_input_buffer_length == 0x08
    assert IRP_LAYOUT_X64.iosl_output_buffer_length == 0x08 and IRP_LAYOUT_X86.iosl_output_buffer_length == 0x04
    assert irp_layout(8) is IRP_LAYOUT_X64 and irp_layout(4) is IRP_LAYOUT_X86
    for bad in (2, 16, True, "8"):
        with pytest.raises(ParseError):
            irp_layout(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("index,x64,x86", [
    (0, 0x70, 0x38), (2, 0x80, 0x40), (14, 0xE0, 0x70), (15, 0xE8, 0x74), (22, 0x120, 0x90), (27, 0x148, 0xA4),
])
def test_major_function_offsets(index, x64, x86):
    assert major_function_offset(index, 8) == x64
    assert major_function_offset(index, 4) == x86
    assert major_function_index(x64, 8) == index
    assert major_function_index(x86, 4) == index


def test_major_function_index_rejects_non_slots():
    assert major_function_index(0x68, 8) is None        # DriverUnload
    assert major_function_index(0x71, 8) is None        # misaligned
    assert major_function_index(0x150, 8) is None       # one past the array
    assert major_function_index(0xA8, 4) is None
    assert major_function_index(-8, 8) is None
    assert major_function_index("0x70", 8) is None      # type: ignore[arg-type]
    assert major_function_index(True, 8) is None


def test_major_function_offset_validation():
    for bad in (-1, 28, True, "1", None):
        with pytest.raises(ParseError):
            major_function_offset(bad)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        major_function_offset(0, 2)
    with pytest.raises(ParseError):
        major_function_name(99)
    assert major_function_name(IRP_MJ_DEVICE_CONTROL) == "IRP_MJ_DEVICE_CONTROL"


def test_layout_selection():
    assert driver_object_layout(8) is LAYOUT_X64
    assert driver_object_layout(4) is LAYOUT_X86
    for arch in ("x86_64", "AMD64", "aarch64", "windows-x86_64", " x64 "):
        assert layout_for_arch(arch) is LAYOUT_X64
    for arch in ("x86", "i386", "windows-x86"):
        assert layout_for_arch(arch) is LAYOUT_X86
    for bad in ("mips", "", 8):
        with pytest.raises(ParseError):
            layout_for_arch(bad)  # type: ignore[arg-type]
    for bad in (0, 2, 16, True, None):
        with pytest.raises(ParseError):
            driver_object_layout(bad)  # type: ignore[arg-type]


def test_classify_offsets():
    field = classify_driver_object_offset(0xE0, 8)
    assert field is not None and field.major == 14 and field.is_major_function
    assert field.name == "MajorFunction[IRP_MJ_DEVICE_CONTROL]"
    assert classify_driver_object_offset(0x70, 4).major == 14
    unload = classify_driver_object_offset(0x68, 8)
    assert unload is not None and unload.name == "DriverUnload" and not unload.is_major_function
    assert classify_driver_object_offset(0x34, 4).name == "DriverUnload"
    assert classify_driver_object_offset(0x69, 8) is None
    assert classify_driver_object_offset(0x1000, 8) is None
    assert classify_driver_object_offset(None, 8) is None  # type: ignore[arg-type]


def test_build_dispatch_table_x64():
    stores = [
        DriverObjectStore(0x70, 0x1100, 0x1010),   # CREATE
        DriverObjectStore(0x80, 0x1100, 0x1014),   # CLOSE (same handler)
        DriverObjectStore(0xE0, 0x1200, 0x1018),   # DEVICE_CONTROL
        DriverObjectStore(0x68, 0x1300, 0x101C),   # DriverUnload
        DriverObjectStore(0x60, 0x1310, 0x1020),   # DriverStartIo
        DriverObjectStore(0x50, 0x1320, 0x1024),   # FastIoDispatch
        DriverObjectStore(0x08, 0x1500, 0x1028, via_extension=True),  # DriverExtension->AddDevice
        DriverObjectStore(0x10, 0x9999, 0x102C),   # Flags: not a pointer member, ignored
        DriverObjectStore(0x71, 0x9999, 0x1030),   # misaligned, ignored
        DriverObjectStore(0xE0, 0, 0x1034),        # NULL store ignored
        DriverObjectStore(0x10, 0x1501, 0x1038, via_extension=True),  # not AddDevice, ignored
    ]
    table = build_dispatch_table(stores, 8)
    assert table.majors == {0: 0x1100, 2: 0x1100, 14: 0x1200}
    assert [e.name for e in table.entries] == ["IRP_MJ_CREATE", "IRP_MJ_CLOSE", "IRP_MJ_DEVICE_CONTROL"]
    assert table.device_control_handler == 0x1200
    assert table.handler_for(27) is None
    assert (table.unload, table.start_io, table.fast_io_dispatch, table.add_device) == (0x1300, 0x1310, 0x1320, 0x1500)
    assert table.handlers_by_address() == {0x1100: (0, 2), 0x1200: (14,)}
    assert table.overwritten == ()
    assert not table.is_empty


def test_later_store_wins_and_overwrites_are_reported():
    stores = [DriverObjectStore(0x38 + i * 4, 0x2000, 0x10 + i) for i in range(28)]  # default handler loop (x86)
    stores.append(DriverObjectStore(0x70, 0x3000, 0x100))   # specific DEVICE_CONTROL handler
    stores.append(DriverObjectStore(0x34, 0x4000, 0x104))
    stores.append(DriverObjectStore(0x34, 0x4001, 0x108))
    stores.append(DriverObjectStore(0x34, 0x4001, 0x108))   # exact duplicate is not an overwrite
    stores.append(DriverObjectStore(0x04, 0x5000, 0x10C, via_extension=True))
    stores.append(DriverObjectStore(0x04, 0x5001, 0x110, via_extension=True))
    table = build_dispatch_table(stores, 4)
    assert len(table.entries) == 28
    assert table.handler_for(14) == 0x3000
    assert table.handler_for(0) == 0x2000
    assert table.unload == 0x4001
    assert table.add_device == 0x5001
    overwritten = {(s.offset, s.value) for s in table.overwritten}
    assert overwritten == {(0x70, 0x2000), (0x34, 0x4000), (0x04, 0x5000)}


def test_build_dispatch_table_validation_and_empty():
    assert build_dispatch_table([], 8).is_empty
    assert DispatchTable(8).device_control_handler is None
    with pytest.raises(ParseError):
        build_dispatch_table([("not", "a store")], 8)  # type: ignore[list-item]
    with pytest.raises(ParseError):
        build_dispatch_table([], 3)
    weird = [DriverObjectStore("x", 1, 0), DriverObjectStore(0x70, True, 0), DriverObjectStore(0x70, -5, 0)]  # type: ignore[arg-type]
    assert build_dispatch_table(weird, 8).is_empty


def test_suggest_handler_name():
    assert suggest_handler_name([14]) == "DispatchDeviceControl"
    assert suggest_handler_name([2, 0]) == "DispatchCreateClose"
    assert suggest_handler_name([0, 2, 18]) == "DispatchCreateCloseCleanup"
    assert suggest_handler_name([27]) == "DispatchPnp"
    assert suggest_handler_name([10]) == "DispatchQueryVolumeInformation"
    assert suggest_handler_name(list(range(28))) == "DispatchShared"
    assert suggest_handler_name([14, 14]) == "DispatchDeviceControl"
    with pytest.raises(ParseError):
        suggest_handler_name([])
    with pytest.raises(ParseError):
        suggest_handler_name([28])


def test_majors_from_mapping():
    assert majors_from_mapping({0: 0x10, 2: 0x10, 14: 0x20}) == {0x10: (0, 2), 0x20: (14,)}
    with pytest.raises(ParseError):
        majors_from_mapping({40: 0x10})
