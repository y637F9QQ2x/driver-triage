"""IOCTL decoding tests.

Known-answer vectors: the named ones use names and codes as published in
Microsoft's MIT-licensed windows-sys crate (the source of
``driver_triage/core/ioctl_names.py``); the expected fields follow from the
documented ``CTL_CODE`` layout.  Vectors labelled ``SYNTHETIC_*`` are made-up
codes written for these tests.
"""

from __future__ import annotations

import pytest

from driver_triage.core import ioctl
from driver_triage.core.errors import ParseError
from driver_triage.core.ioctl import (
    ACCESS_NAMES,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    DEVICE_TYPE_NAMES,
    METHOD_NAMES,
    IOCTLInfo,
    ctl_code,
    decode_ioctl,
    device_type_aliases,
    device_type_name,
    encode_ioctl,
    ioctl_confidence,
    is_plausible_ioctl,
    normalize_constant,
    parse_ioctl_text,
)

# name, code, device_type, function, method, access
SDK_VECTORS = [
    ("IOCTL_DISK_GET_DRIVE_GEOMETRY", 0x00070000, 0x07, 0x000, 0, 0),
    ("IOCTL_DISK_GET_DRIVE_GEOMETRY_EX", 0x000700A0, 0x07, 0x028, 0, 0),
    ("IOCTL_DISK_GET_LENGTH_INFO", 0x0007405C, 0x07, 0x017, 0, 1),
    ("IOCTL_DISK_SET_DRIVE_LAYOUT_EX", 0x0007C054, 0x07, 0x015, 0, 3),
    ("SYNTHETIC_DISK_019_BUFFERED_RW", 0x0007C064, 0x07, 0x019, 0, 3),
    ("IOCTL_STORAGE_QUERY_PROPERTY", 0x002D1400, 0x2D, 0x500, 0, 0),
    ("IOCTL_STORAGE_EJECT_MEDIA", 0x002D4808, 0x2D, 0x202, 0, 1),
    ("IOCTL_STORAGE_GET_DEVICE_NUMBER", 0x002D1080, 0x2D, 0x420, 0, 0),
    ("IOCTL_SCSI_PASS_THROUGH", 0x0004D004, 0x04, 0x401, 0, 3),
    ("IOCTL_SCSI_PASS_THROUGH_DIRECT", 0x0004D014, 0x04, 0x405, 0, 3),
    ("IOCTL_SCSI_MINIPORT", 0x0004D008, 0x04, 0x402, 0, 3),
    ("IOCTL_CDROM_RAW_READ", 0x0002403E, 0x02, 0x00F, 2, 1),
    ("SYNTHETIC_KEYBOARD_100_IN_DIRECT", 0x000B0191, 0x0B, 100, 1, 0),
    ("SYNTHETIC_KEYBOARD_100_OUT_DIRECT", 0x000B0192, 0x0B, 100, 2, 0),
    ("FSCTL_LOCK_VOLUME", 0x00090018, 0x09, 6, 0, 0),
    ("FSCTL_GET_RETRIEVAL_POINTERS", 0x00090073, 0x09, 28, 3, 0),
    ("FSCTL_MOVE_FILE", 0x00090074, 0x09, 29, 0, 0),
    ("FSCTL_SET_REPARSE_POINT", 0x000900A4, 0x09, 41, 0, 0),
    ("FSCTL_GET_REPARSE_POINT", 0x000900A8, 0x09, 42, 0, 0),
    ("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS", 0x00560000, 0x56, 0, 0, 0),
    ("IOCTL_VOLUME_QUERY_VOLUME_NUMBER", 0x0056001C, 0x56, 7, 0, 0),
    ("SYNTHETIC_6D_002_BUFFERED", 0x006D0008, 0x6D, 2, 0, 0),
    ("FSCTL_PIPE_PEEK", 0x0011400C, 0x11, 3, 0, 1),
    ("FSCTL_PIPE_TRANSCEIVE", 0x0011C017, 0x11, 5, 3, 3),
    ("SYNTHETIC_UNKNOWN_800_NEITHER", 0x00222003, 0x22, 0x800, 3, 0),
    ("SYNTHETIC_UNKNOWN_802_NEITHER", 0x0022200B, 0x22, 0x802, 3, 0),
    ("SYNTHETIC_VENDOR_9C40_900_BUFFERED_RW", 0x9C40E400, 0x9C40, 0x900, 0, 3),
    ("SYNTHETIC_MAX_FIELDS", 0xFFFFFFFF, 0xFFFF, 0xFFF, 3, 3),
]


@pytest.mark.parametrize("name,code,device_type,function,method,access", SDK_VECTORS)
def test_sdk_known_answers(name, code, device_type, function, method, access):
    info = decode_ioctl(code)
    assert (info.device_type, info.function, info.method, info.access) == (device_type, function, method, access), name
    assert info.code == code
    assert encode_ioctl(device_type, function, method, access) == code
    assert info.method_name == METHOD_NAMES[method]
    assert info.access_name == ACCESS_NAMES[access]


def test_spec_example_0x222003():
    info = decode_ioctl(0x222003)
    assert info.device_type == 0x22
    assert info.device_name == "FILE_DEVICE_UNKNOWN"
    assert info.method == 3 and info.method_name == "METHOD_NEITHER"
    assert info.access == 0 and info.access_name == "FILE_ANY_ACCESS"
    # CTL_CODE(DeviceType, Function, Method, Access): (0x222003 >> 2) & 0xFFF == 0x800
    assert info.function == 0x800
    assert info.is_vendor_function and not info.is_vendor_device
    assert info.is_method_neither and info.is_any_access and not info.is_direct
    assert info.ctl_code_expression() == "CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)"
    assert info.summary() == "0x00222003 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)"


def test_decode_formula_matches_spec_bitfields():
    for code in (0, 1, 0x12345678, 0x80002048, 0xAA013044, 0xFFFFFFFF, 0x9B0C1EC4):
        info = decode_ioctl(code)
        assert info.device_type == code >> 16
        assert info.access == (code >> 14) & 3
        assert info.function == (code >> 2) & 0xFFF
        assert info.method == code & 3


def test_device_names():
    assert decode_ioctl(0x00070000).device_name == "FILE_DEVICE_DISK"
    assert decode_ioctl(0x00120000).device_name == "FILE_DEVICE_NETWORK"
    assert device_type_name(0x0061) == "FILE_DEVICE_SOUNDWIRE"
    assert device_type_name(0x0053) == "FILE_DEVICE_VIRTUAL_BLOCK"
    # device types the bundled MIT-licensed tables do not name (README: Limitations)
    assert device_type_name(0x0067) == "UNRECOGNIZED_0x0067"
    assert device_type_name(0x006D) == "UNRECOGNIZED_0x006D"
    assert device_type_name(0x9C40) == "VENDOR_0x9C40"
    assert device_type_name(0x003C) == "UNRECOGNIZED_0x003C"
    assert device_type_name(0) == "UNRECOGNIZED_0x0000"
    assert device_type_aliases(0x0056) == ("IOCTL_VOLUME_BASE",)
    assert device_type_aliases(0x1234) == ()
    assert DEVICE_TYPE_NAMES[0x22] == "FILE_DEVICE_UNKNOWN"
    assert len(DEVICE_TYPE_NAMES) == len(set(DEVICE_TYPE_NAMES.values()))


def test_alias_only_device_type(monkeypatch):
    """A device type known only by another spelling still counts as known (synthetic alias:
    every alias in the bundled tables also has a FILE_DEVICE_* name)."""
    monkeypatch.setitem(ioctl.DEVICE_TYPE_ALIASES, 0x006D, ("EXAMPLE_CONTROLTYPE",))
    assert device_type_name(0x006D) == "EXAMPLE_CONTROLTYPE"
    assert ioctl_confidence(0x006D0008) == CONFIDENCE_MEDIUM
    assert decode_ioctl(0x006D0008).ctl_code_expression().startswith("CTL_CODE(EXAMPLE_CONTROLTYPE, 0x002,")


def test_method_and_access_name_helpers():
    assert ioctl.method_name(1) == "METHOD_IN_DIRECT"
    assert ioctl.access_name(3) == "FILE_READ_ACCESS | FILE_WRITE_ACCESS"
    with pytest.raises(ParseError):
        ioctl.method_name(4)
    with pytest.raises(ParseError):
        ioctl.access_name(-1)


@pytest.mark.parametrize("bad", [-1, 0x1_0000_0000, True, 1.5, "0x10", None])
def test_decode_rejects_invalid(bad):
    with pytest.raises(ParseError):
        decode_ioctl(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("args", [
    (0x10000, 0, 0, 0), (0, 0x1000, 0, 0), (0, 0, 4, 0), (0, 0, 0, 4), (-1, 0, 0, 0), (True, 0, 0, 0),
])
def test_encode_rejects_out_of_range(args):
    with pytest.raises(ParseError):
        encode_ioctl(*args)


def test_ctl_code_alias():
    assert ctl_code is encode_ioctl


def test_ioctlinfo_validates_fields():
    with pytest.raises(ParseError):
        IOCTLInfo(0x10000, 0, 0, 0, "x", "y", "z")
    with pytest.raises(ParseError):
        IOCTLInfo(0, 0, 0, 0, "x", "y", 3)  # type: ignore[arg-type]


def test_roundtrip_exhaustive_fields_sample():
    for device_type in (0, 1, 0x22, 0x7FFF, 0x8000, 0xFFFF):
        for function in (0, 1, 0x7FF, 0x800, 0xFFF):
            for method in range(4):
                for access in range(4):
                    code = encode_ioctl(device_type, function, method, access)
                    info = decode_ioctl(code)
                    assert (info.device_type, info.function, info.method, info.access) == (
                        device_type, function, method, access)
                    assert parse_ioctl_text(info.ctl_code_expression()) == code
                    assert parse_ioctl_text(f"0x{code:08X}") == code


def test_normalize_constant():
    assert normalize_constant(0x222003) == 0x222003
    assert normalize_constant(-0x63BF1C00) == 0x9C40E400
    assert normalize_constant(0xFFFFFFFF9C40E400, 8) == 0x9C40E400
    assert normalize_constant(0xFFFFFFFF, 4) == 0xFFFFFFFF
    assert normalize_constant(-1) == 0xFFFFFFFF
    assert normalize_constant(0x1_0000_0000) is None
    assert normalize_constant(0x7FFFFFFF00000000) is None
    assert normalize_constant(-0x80000001) is None
    assert normalize_constant(0x222003, 2) is None
    assert normalize_constant(0x222003, 1) is None
    assert normalize_constant(0x222003, -3) == 0x222003
    assert normalize_constant(0x222003, True) == 0x222003  # bogus size ignored
    assert normalize_constant(True) is None
    assert normalize_constant("1") is None  # type: ignore[arg-type]


@pytest.mark.parametrize("code,expected", [
    (0x00222003, CONFIDENCE_HIGH),      # FILE_DEVICE_UNKNOWN, custom function
    (0x9C40E400, CONFIDENCE_HIGH),      # vendor device, custom function
    (0x80002048, CONFIDENCE_HIGH),      # vendor 0x8000 with custom function (custom bit set)
    (0xC3502808, CONFIDENCE_HIGH),      # vendor device type 0xC350 (50000)
    (0x9B0C1EC4, CONFIDENCE_MEDIUM),    # vendor device, Microsoft-range function (0x7B1)
    (0x0007405C, CONFIDENCE_MEDIUM),    # IOCTL_DISK_GET_LENGTH_INFO
    (0x0056001C, CONFIDENCE_MEDIUM),    # IOCTL_VOLUME_QUERY_VOLUME_NUMBER
    (0x006D0008, CONFIDENCE_LOW),       # a device type the bundled tables do not name
    (0x00070000, CONFIDENCE_LOW),       # low 16 bits zero: also a common size constant
    (0x80000000, CONFIDENCE_LOW),
    (0x003C0004, CONFIDENCE_LOW),       # unassigned Microsoft device type
    (0xC0000022, CONFIDENCE_LOW),       # STATUS_ACCESS_DENIED
    (0x80000005, CONFIDENCE_LOW),       # STATUS_BUFFER_OVERFLOW
    (0xC01C000F, CONFIDENCE_LOW),       # STATUS_FLT_* (facility 0x1C)
    (0x80072EE2, CONFIDENCE_LOW),       # HRESULT_FROM_WIN32(ERROR_INTERNET_TIMEOUT)
    (0x00060001, CONFIDENCE_LOW),       # function 0 on a Microsoft device type (version-like)
    (0x0011C017, CONFIDENCE_MEDIUM),    # FSCTL_PIPE_TRANSCEIVE
    (0x9C400003, CONFIDENCE_MEDIUM),    # vendor device type with function 0 stays plausible
    (0x00003000, None),                 # device type 0
    (0xFFFFFFF0, None),                 # small negative number
    (0x00100000 - 0x100000, None),
    (0x1_0000_0000, None),
    (-5, None),
    ("0x10", None),
    (True, None),
])
def test_confidence(code, expected):
    assert ioctl_confidence(code) == expected


def test_is_plausible_strict_vs_permissive():
    assert is_plausible_ioctl(0x222003)
    assert not is_plausible_ioctl(0xC0000022)
    assert is_plausible_ioctl(0xC0000022, strict=False)
    assert not is_plausible_ioctl(0xFFFFFFFF, strict=False)
    assert not is_plausible_ioctl(None)


@pytest.mark.parametrize("text,expected", [
    ("0x222003", 0x222003),
    ("0X222003", 0x222003),
    ("  0x222003  ", 0x222003),
    ("222003h", 0x222003),
    ("222003H", 0x222003),
    ("2236419", 0x222003),
    ("0x222003UL", 0x222003),
    ("2236419u", 0x222003),
    ("CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)", 0x222003),
    ("ctl_code(file_device_unknown, 2048, method_neither, file_any_access)", 0x222003),
    ("CTL_CODE(IOCTL_STORAGE_BASE, 0x0202, METHOD_BUFFERED, FILE_READ_ACCESS)", 0x002D4808),
    ("CTL_CODE(IOCTL_SCSI_BASE, 0x0405, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)", 0x0004D014),
    ("CTL_CODE(FILE_DEVICE_NAMED_PIPE, 5, METHOD_NEITHER, FILE_READ_DATA | FILE_WRITE_DATA)", 0x0011C017),
    ("CTL_CODE(IOCTL_VOLUME_BASE, 7, METHOD_BUFFERED, FILE_ANY_ACCESS)", 0x0056001C),
    ("CTL_CODE(VOLSNAPCONTROLTYPE, 0, METHOD_BUFFERED, 3)", 0x0053C000),
    ("CTL_CODE(FILE_DEVICE_KEYBOARD, (100), METHOD_DIRECT_TO_HARDWARE, FILE_SPECIAL_ACCESS)", 0x000B0191),
    ("CTL_CODE(0x9C40, 0x800 + 0x100, METHOD_BUFFERED, 3)", 0x9C40E400),
    ("0x220000 | 0x2003", 0x222003),
    ("(0x220000) + (0x2003)", 0x222003),
    ("0h", 0),
])
def test_parse_ioctl_text(text, expected):
    assert parse_ioctl_text(text) == expected


def test_parse_ioctl_text_bytes_input():
    assert parse_ioctl_text(b"0x222003") == 0x222003
    assert parse_ioctl_text(bytearray(b"222003h")) == 0x222003


@pytest.mark.parametrize("text", [
    "", "   ", "0x", "0xZZ", "12ab", "0x222003 0x1", "CTL_CODE(1, 2, 3)", "CTL_CODE(1, 2, 3, 4, 5)",
    "CTL_CODE(0x10000, 0, 0, 0)", "CTL_CODE(0, 0x1000, 0, 0)", "CTL_CODE(0, 0, 4, 0)", "CTL_CODE(0, 0, 0, 4)",
    "UNKNOWN_SYMBOL", "0x1FFFFFFFF", "0xFFFFFFFF + 1", "4294967296", "-1", "0x10 |", "(0x10", "0x10)",
    "CTL_CODE", "CTL_CODE(", "1" * 21, "0x" + "f" * 21, "((((((((((1))))))))))", "0x10 * 2", "0x10;rm",
    "é", "0x10\x00", "a" * 600, 12345, None,
])
def test_parse_ioctl_text_rejects(text):
    with pytest.raises(ParseError):
        parse_ioctl_text(text)  # type: ignore[arg-type]


def test_parse_ioctl_text_rejects_non_ascii_bytes_and_oversize():
    with pytest.raises(ParseError):
        parse_ioctl_text(b"\xff\xfe")
    with pytest.raises(ParseError):
        parse_ioctl_text(b"1" * 600)


def test_parse_depth_limit_is_enforced_without_recursion_error():
    text = "(" * 200 + "1" + ")" * 200
    with pytest.raises(ParseError):
        parse_ioctl_text(text)


def test_token_limit():
    with pytest.raises(ParseError):
        parse_ioctl_text(" | ".join(["1"] * 100))
