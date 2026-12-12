"""Tables, PE/SEH parsing, prototypes, driver-model detection and the annotation log."""

from __future__ import annotations

import json
import random

import pytest

from driver_triage.core.annotations import LOG_VERSION, AnnotationLog, NewerLogError
from driver_triage.core.errors import ParseError
from driver_triage.core.model import detect_driver_model, kernel_imports
from driver_triage.core.pe import ScopeRange, in_except_scope, parse_pe_header, parse_scope_tables
from driver_triage.core.prototypes import (
    PROTOTYPES,
    ROLE_DISPATCH,
    TYPE_FALLBACKS,
    prototype_text,
    required_types,
    role_for_name,
)
from driver_triage.core.tables import infer_stride, read_ioctl_table, scan_ioctl_tables

# ------------------------------------------------------------------------ tables

BASE = 0x140003000
CODE_START, CODE_END = 0x140001000, 0x140002000


def is_code(address):
    return CODE_START <= address < CODE_END


def _table(entries, stride=16, code_offset=0, pointer_size=8, handler_offset=8, trailer=b"\0" * 64):
    blob = bytearray()
    for code, handler in entries:
        entry = bytearray(stride)
        entry[code_offset:code_offset + 4] = code.to_bytes(4, "little")
        if handler is not None:
            entry[handler_offset:handler_offset + pointer_size] = handler.to_bytes(pointer_size, "little")
        blob += entry
    return bytes(blob) + trailer


def reader(blob, base=BASE):
    def read(address, length):
        offset = address - base
        if offset < 0:
            return b""
        return blob[offset:offset + length]
    return read


def test_read_ioctl_table_known_and_inferred_stride():
    blob = _table([(0x9C402000, 0x140001100), (0x9C402004, 0x140001200), (0x9C402008, 0x140001300)])
    table = read_ioctl_table(reader(blob), BASE, 16, 0, 8, is_code)
    assert [(e.code, e.handler) for e in table.entries] == [
        (0x9C402000, 0x140001100), (0x9C402004, 0x140001200), (0x9C402008, 0x140001300)]
    assert table.entries[1].address == BASE + 16
    inferred = read_ioctl_table(reader(blob), BASE, 0, 0, 8, is_code)
    assert inferred.stride == 16 and len(inferred.entries) == 3
    assert infer_stride(blob, 0, 8) == 16


def test_read_ioctl_table_code_after_handler_and_stops():
    blob = _table([(0x222003, 0x140001100), (0x222007, None), (0x222003, 0x140001300)], stride=24, code_offset=16,
                  handler_offset=0)
    table = read_ioctl_table(reader(blob), BASE, 24, 16, 8, is_code)
    assert [(e.code, e.handler) for e in table.entries] == [(0x222003, 0x140001100), (0x222007, None)]  # duplicate stops


def test_read_ioctl_table_single_entry_and_failures():
    single = _table([(0x222003, None)])
    one = read_ioctl_table(reader(single), BASE, 0, 0, 8, is_code)
    assert one.stride == 0 and [e.code for e in one.entries] == [0x222003]
    assert read_ioctl_table(reader(b"\0" * 64), BASE, 0, 0, 8, is_code) is None
    assert read_ioctl_table(reader(b"\0" * 64), BASE, 16, 0, 8, is_code) is None
    assert read_ioctl_table(lambda a, n: (_ for _ in ()).throw(RuntimeError()), BASE, 16, 0, 8, is_code) is None
    assert read_ioctl_table(lambda a, n: "text", BASE, 16, 0, 8, is_code) is None
    assert read_ioctl_table(reader(single), BASE, 8, 6, 8, is_code) is None  # code does not fit the stride
    for bad in ((-1, 16, 0, 8), (BASE, 0x200, 0, 8), (BASE, 16, 0x200, 8), (BASE, 16, 0, 3)):
        with pytest.raises(ParseError):
            read_ioctl_table(reader(single), *bad, is_code)


def test_read_ioctl_table_grows_its_read_and_tolerates_bad_predicates():
    entries = [(0x9C400000 + 4 * i, 0x140001000 + i) for i in range(100)]
    blob = _table(entries, stride=16)
    table = read_ioctl_table(reader(blob), BASE, 16, 0, 8, is_code)
    assert len(table.entries) == 100

    def broken(address):
        raise ValueError("predicate failure")

    assert all(e.handler is None for e in read_ioctl_table(reader(blob), BASE, 16, 0, 8, broken).entries)


def test_scan_ioctl_tables_finds_runs_with_code_pointers():
    junk = bytes(64)
    blob = junk + _table([(0x9C402000, 0x140001100), (0x9C402004, 0x140001200), (0x9C402008, 0x140001300)], stride=16,
                         handler_offset=8) + junk
    (table,) = scan_ioctl_tables(blob, BASE, 8, is_code)
    assert table.base == BASE + 64 and table.stride == 16 and len(table.entries) == 3
    short = junk + _table([(0x9C402000, 0x140001100), (0x9C402004, 0x140001200)]) + junk
    assert scan_ioctl_tables(short, BASE, 8, is_code) == []
    no_handlers = junk + _table([(0x9C402000, 0x10), (0x9C402004, 0x10), (0x9C402008, 0x10)]) + junk
    assert scan_ioctl_tables(no_handlers, BASE, 8, is_code) == []
    with pytest.raises(ParseError):
        scan_ioctl_tables(blob, BASE, 3, is_code)
    with pytest.raises(ParseError):
        scan_ioctl_tables(blob, -1, 8, is_code)


def test_scan_ioctl_tables_fuzz_never_raises_unexpected():
    rng = random.Random(42)
    for _ in range(300):
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 256)))
        for table in scan_ioctl_tables(blob, BASE, rng.choice([4, 8]), is_code):
            assert len(table.entries) >= 3
        try:
            read_ioctl_table(reader(blob), BASE, rng.choice([0, 8, 12, 16]), rng.choice([0, 4, 8]), 8, is_code)
        except ParseError:
            pass


# ------------------------------------------------------------------------ PE / SEH


def _pe(machine=0x8664, magic=0x20B, subsystem=1, exception=(0x3000, 24), optional_size=0xF0, directories=16):
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\0\0"
    data[0x84:0x86] = machine.to_bytes(2, "little")
    data[0x94:0x96] = optional_size.to_bytes(2, "little")
    optional = 0x98
    data[optional:optional + 2] = magic.to_bytes(2, "little")
    data[optional + 56:optional + 60] = (0x8000).to_bytes(4, "little")
    data[optional + 68:optional + 70] = subsystem.to_bytes(2, "little")
    count_at = optional + (108 if magic == 0x20B else 92)
    dirs = optional + (112 if magic == 0x20B else 96)
    data[count_at:count_at + 4] = directories.to_bytes(4, "little")
    data[dirs + 24:dirs + 28] = exception[0].to_bytes(4, "little")
    data[dirs + 28:dirs + 32] = exception[1].to_bytes(4, "little")
    return bytes(data)


def test_parse_pe_header():
    header = parse_pe_header(_pe())
    assert header.machine == 0x8664 and header.pe32_plus and header.is_native and header.subsystem_name == "NATIVE"
    assert (header.exception_rva, header.exception_size, header.size_of_image) == (0x3000, 24, 0x8000)
    gui = parse_pe_header(_pe(machine=0x14C, magic=0x10B, subsystem=2, directories=2))
    assert not gui.pe32_plus and not gui.is_native and gui.subsystem_name == "WINDOWS_GUI"
    assert gui.exception_size == 0
    assert parse_pe_header(_pe(subsystem=0x77)).subsystem_name == "0x77"
    small_optional = parse_pe_header(_pe(optional_size=72))
    assert small_optional.exception_size == 0


@pytest.mark.parametrize("mutate", [
    lambda d: b"ZM" + d[2:],
    lambda d: d[:0x3C] + (0x20000).to_bytes(4, "little") + d[0x40:],
    lambda d: d[:0x80] + b"XX\0\0" + d[0x84:],
    lambda d: d[:0x98] + b"\x0b\x03" + d[0x9A:],
    lambda d: d[:0x94] + (10).to_bytes(2, "little") + d[0x96:],
    lambda d: d[:0x60],
])
def test_parse_pe_header_rejects(mutate):
    with pytest.raises(ParseError):
        parse_pe_header(mutate(_pe()))


def _image_with_scopes():
    image = bytearray(0x4000)
    # RUNTIME_FUNCTION table at 0x3000: f1 (0x1000-0x1100) with a C scope table, f2 chained, f3 without handler
    rows = [(0x1000, 0x1100, 0x2000), (0x1100, 0x1200, 0x2100), (0x1200, 0x1300, 0x2200), (0x1300, 0x1400, 0x2301),
            (0x1400, 0x1500, 0x2400), (0x1500, 0x1600, 0x2500)]
    for index, (begin, end, unwind) in enumerate(rows):
        image[0x3000 + 12 * index:0x3000 + 12 * index + 12] = b"".join(v.to_bytes(4, "little") for v in (begin, end, unwind))
    # UNWIND_INFO version 1, flags EHANDLER, 1 unwind code (padded to 2)
    image[0x2000:0x2004] = bytes([1 | (1 << 3), 4, 1, 0])
    handler_offset = 0x2000 + 4 + 4
    image[handler_offset:handler_offset + 4] = (0x1F00).to_bytes(4, "little")
    image[handler_offset + 4:handler_offset + 8] = (2).to_bytes(4, "little")
    scopes = [(0x1010, 0x1040, 1, 0x1080), (0x1050, 0x1060, 0x1F80, 0)]
    for i, record in enumerate(scopes):
        start = handler_offset + 8 + 16 * i
        image[start:start + 16] = b"".join(v.to_bytes(4, "little") for v in record)
    image[0x2100:0x2104] = bytes([1 | (4 << 3), 0, 0, 0])          # chained
    image[0x2200:0x2204] = bytes([1, 0, 0, 0])                    # no handler
    # 0x2400: handler whose data is not a scope table (count too large)
    image[0x2400:0x2404] = bytes([1 | (1 << 3), 0, 0, 0])
    image[0x2404:0x2408] = (0x1F00).to_bytes(4, "little")
    image[0x2408:0x240C] = (5000).to_bytes(4, "little")
    # 0x2500: scope outside its function
    image[0x2500:0x2504] = bytes([1 | (2 << 3), 0, 0, 0])
    image[0x2504:0x2508] = (0x1F00).to_bytes(4, "little")
    image[0x2508:0x250C] = (1).to_bytes(4, "little")
    image[0x250C:0x251C] = b"".join(v.to_bytes(4, "little") for v in (0x1000, 0x1010, 1, 0x1520))
    return bytes(image)


def test_parse_scope_tables():
    image = _image_with_scopes()

    def read(rva, length):
        return image[rva:rva + length]

    scopes = parse_scope_tables(read, 0x3000, 6 * 12, size_of_image=len(image))
    assert scopes == (ScopeRange(0x1010, 0x1040, 1, 0x1080), ScopeRange(0x1050, 0x1060, 0x1F80, 0))
    assert scopes[0].is_except and not scopes[1].is_except
    assert in_except_scope(0x1020, scopes) and not in_except_scope(0x1055, scopes)  # __finally does not count
    assert not in_except_scope(0x1020, ())
    assert parse_scope_tables(read, 0x3000, 0) == ()
    with pytest.raises(ParseError):
        parse_scope_tables(read, 0x3000, 13)
    with pytest.raises(ParseError):
        parse_scope_tables(lambda rva, n: b"", 0x3000, 12)
    with pytest.raises(ParseError):
        parse_scope_tables(lambda rva, n: (_ for _ in ()).throw(OSError()), 0x3000, 12)
    truncated = parse_scope_tables(lambda rva, n: image[rva:rva + n] if rva == 0x3000 else b"", 0x3000, 12)
    assert truncated == ()


# ------------------------------------------------------------------------ prototypes


def test_prototypes_render_with_and_without_wdk_types():
    known = prototype_text(ROLE_DISPATCH, "DispatchDeviceControl")
    assert known == "NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)"
    x86 = prototype_text(ROLE_DISPATCH, "DispatchCreate", available=lambda t: False, pointer_size=4)
    assert x86 == "int32_t __stdcall DispatchCreate(void* DeviceObject, void* Irp)"
    kmdf = prototype_text("EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL", "EvtIoDeviceControl", pointer_size=4,
                          available=lambda t: t != "WDFQUEUE")
    # x86 kernel-mode builds use /Gz: KMDF callbacks are __stdcall like DRIVER_DISPATCH
    assert kmdf == ("void __stdcall EvtIoDeviceControl(void* Queue, WDFREQUEST Request, size_t OutputBufferLength, "
                    "size_t InputBufferLength, ULONG IoControlCode)")
    for role in PROTOTYPES:
        assert " __stdcall " in prototype_text(role, "f", pointer_size=4)
        assert "__stdcall" not in prototype_text(role, "f", pointer_size=8)
    # without size_t in the view the stand-in is pointer-sized, so later stack parameters keep their slots
    no_size_t = lambda t: t not in ("WDFQUEUE", "size_t")  # noqa: E731
    x86_kmdf = prototype_text("EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL", "EvtIoDeviceControl", pointer_size=4,
                              available=no_size_t)
    assert "uint32_t OutputBufferLength" in x86_kmdf and "uint32_t InputBufferLength" in x86_kmdf
    assert "uint64_t" not in x86_kmdf
    x64_kmdf = prototype_text("EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL", "EvtIoDeviceControl", pointer_size=8,
                              available=no_size_t)
    assert x64_kmdf == ("void EvtIoDeviceControl(void* Queue, WDFREQUEST Request, uint64_t OutputBufferLength, "
                        "uint64_t InputBufferLength, ULONG IoControlCode)")

    def explode(name):
        raise RuntimeError(name)

    assert prototype_text("DRIVER_UNLOAD", "DriverUnload", available=explode) == "void DriverUnload(void* DriverObject)"
    assert required_types(ROLE_DISPATCH) == ("NTSTATUS", "PDEVICE_OBJECT", "PIRP")
    assert set(TYPE_FALLBACKS) >= {t for role in PROTOTYPES for t in required_types(role)}
    for bad in (("NOPE", "f"), (ROLE_DISPATCH, "not an identifier"), (ROLE_DISPATCH, 5)):
        with pytest.raises(ParseError):
            prototype_text(*bad)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        required_types("NOPE")


@pytest.mark.parametrize("name,role", [
    ("DispatchDeviceControl", ROLE_DISPATCH), ("DispatchDefault", ROLE_DISPATCH), ("DriverUnload", "DRIVER_UNLOAD"),
    ("FastIoDeviceControl", "FAST_IO_DEVICE_CONTROL"), ("EvtIoInCallerContext", "EVT_WDF_IO_IN_CALLER_CONTEXT"),
    ("EvtDeviceWdmIrpPreprocess", "EVT_WDFDEVICE_WDM_IRP_PREPROCESS"), ("Ioctl_00222003", None), (None, None),
])
def test_role_for_name(name, role):
    assert role_for_name(name) == role


# ------------------------------------------------------------------------ model


def test_kernel_imports_and_model():
    names = ["IoCreateDevice", "IofCompleteRequest", "KfRaiseIrql", "ExAllocatePool2", "Exit", "SetupDiGetClassDevs",
             "CreateFileW", "WdfVersionBind", "DbgPrint", "Process32First", 5]
    assert kernel_imports(names) == ("DbgPrint", "ExAllocatePool2", "IoCreateDevice", "IofCompleteRequest",
                                     "KfRaiseIrql", "WdfVersionBind")
    assert detect_driver_model(has_dispatch=False, has_wdf=True, imports=[], native_subsystem=False).model == "KMDF"
    assert detect_driver_model(has_dispatch=False, has_wdf=False, imports=["WdfVersionBind"],
                               native_subsystem=None).model == "KMDF"
    wdm = detect_driver_model(has_dispatch=True, has_wdf=False, imports=["IoCreateDevice"], native_subsystem=True)
    assert wdm.model == "WDM" and wdm.kernel and len(wdm.reasons) == 3
    user = detect_driver_model(has_dispatch=False, has_wdf=False, imports=["CreateFileW", "ExitProcess"],
                               native_subsystem=False)
    assert user.model == "unknown" and not user.kernel and user.reasons == ()


# ------------------------------------------------------------------------ annotation log


def test_annotation_log_roundtrip_and_validation():
    log = AnnotationLog(comments=((1, 2, "IOCTL x"),), highlights=((1, 2),), tags=((1, 2, "Driver Triage", "address"),),
                        renames=((3, "DispatchDeviceControl"),), enums=((1, 2, 0x222003, 1),),
                        function_comments=((3, "Driver Triage: role"),))
    assert AnnotationLog.from_json(log.to_json()) == log
    assert AnnotationLog.from_json(log.to_json().encode()) == log
    assert not log.is_empty and AnnotationLog().is_empty
    good = json.loads(log.to_json())
    bad_documents = [
        "{", "[]", json.dumps({"format": "other"}), b"\xff", 5,
        json.dumps({**good, "comments": "x"}), json.dumps({**good, "comments": [[1, 2]]}),
        json.dumps({**good, "comments": [[1, 2, 3]]}), json.dumps({**good, "highlights": [[-1, 0]]}),
        json.dumps({**good, "renames": [[True, "x"]]}), json.dumps({**good, "tags": [[1, 2, "x" * 5000, "data"]]}),
    ]
    for text in bad_documents:
        with pytest.raises(ParseError):
            AnnotationLog.from_json(text)
    minimal = AnnotationLog.from_json(json.dumps({"format": "driver-triage-annotations"}))
    assert minimal.is_empty


def test_annotation_log_is_versioned():
    log = AnnotationLog(comments=((1, 2, "IOCTL x"),))
    assert '"version":1' in log.to_json() and json.loads(log.to_json())["version"] == LOG_VERSION == 1
    unversioned = json.loads(log.to_json())
    del unversioned["version"]
    assert AnnotationLog.from_json(json.dumps(unversioned)) == log  # logs of 1.0.0 carry no version
    newer = {**unversioned, "version": 2, "something_new": [1]}
    with pytest.raises(NewerLogError, match="newer Driver Triage"):
        AnnotationLog.from_json(json.dumps(newer))
    assert issubclass(NewerLogError, ParseError)
    for bad in ("x", 0, -1, True, 1.0, None):
        with pytest.raises(ParseError) as raised:
            AnnotationLog.from_json(json.dumps({**unversioned, "version": bad}))
        assert not isinstance(raised.value, NewerLogError)
