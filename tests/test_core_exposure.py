"""Device exposure: device-creation scan, strings, SDDL verdicts (core/exposure.py)."""

from __future__ import annotations

import pytest

from driver_triage.core.errors import ParseError
from driver_triage.core.exposure import (
    EXPOSURE_RESTRICTED,
    EXPOSURE_UNKNOWN,
    EXPOSURE_WORLD,
    FILE_DEVICE_SECURE_OPEN,
    DeviceCall,
    StringRef,
    assess_exposure,
    assess_sddl,
    decode_counted,
    decode_utf16z,
    parse_unicode_string,
    scan_device_setup,
    user_mode_path,
)
from driver_triage.core.il import ILExpr, ILFunction, ILVar


def E(op, address=0, size=0, **fields):
    return ILExpr(op, tuple(fields.items()), address, size)


def V(var):
    return E("VAR", var=var)


def C(value):
    return E("CONST", constant=value)


def P(value):
    return E("CONST_PTR", constant=value)


def I(name):
    return E("IMPORT", constant=0x9000, name=name)


def reg(name, storage):
    return ILVar(f"register:0:{storage}", name, "register", storage)


def stack(name, offset):
    return ILVar(f"stack:0:{offset}", name, "stack", offset)


DRIVER, RCX, R8, RDX = reg("DriverObject", 1), reg("rcx", 2), reg("r8", 3), reg("rdx", 4)
NAME, LINK, LITERAL = stack("DeviceName", -0x40), stack("LinkName", -0x30), stack("Literal", -0x60)


def test_scan_wdm_device_setup_like_mlil():
    """Synthetic MLIL in the usual compiler shape ``rcx_1 = &var; RtlInitUnicodeString(rcx_1, u"...")``."""
    body = (
        E("SET_VAR", 0x10, dest=RCX, src=E("ADDRESS_OF", src=NAME)),
        E("CALL", 0x14, output=(), dest=I("RtlInitUnicodeString"), params=(V(RCX), P(0x140005000))),
        E("SET_VAR", 0x18, dest=R8, src=E("ADDRESS_OF", src=NAME)),
        E("CALL", 0x1C, output=(RCX,), dest=I("IoCreateDevice"),
          params=(V(DRIVER), C(0), V(R8), C(0x22), C(0), C(0), E("ADDRESS_OF", src=stack("dev", -8)))),
        E("CALL", 0x20, output=(), dest=I("RtlInitUnicodeString"), params=(E("ADDRESS_OF", src=LINK), P(0x140005100))),
        E("CALL", 0x24, output=(), dest=I("IoCreateSymbolicLink"),
          params=(E("ADDRESS_OF", src=LINK), E("ADDRESS_OF", src=NAME))),
        # a stack UNICODE_STRING written field by field (RTL_CONSTANT_STRING)
        E("SET_VAR_FIELD", 0x28, dest=LITERAL, offset=8, src=P(0x140005200)),
        E("CALL", 0x2C, output=(), dest=E("LOAD", src=I("IoRegisterDeviceInterface")), params=()),
        E("CALL", 0x30, output=(), dest=I("IoCreateDeviceSecure"),
          params=(V(DRIVER), C(0), E("ADDRESS_OF", src=LITERAL), C(0x22), C(0x100), C(1), P(0x140006000), C(0),
                  C(0))),
        E("CALL", 0x34, output=(), dest=I("ObSetSecurityObjectByPointer"), params=()),
        E("STORE", 0x38, dest=E("ADD", left=E("ADDRESS_OF", src=LITERAL), right=C(8)), src=C(0)),
    )
    scan = scan_device_setup(ILFunction(0x1000, "DriverEntry", (DRIVER,), body), 8)
    apis = [c.api for c in scan.calls]
    assert apis == ["IoCreateDevice", "IoCreateSymbolicLink", "IoRegisterDeviceInterface", "IoCreateDeviceSecure"]
    create = scan.calls[0]
    assert create.string("name") == StringRef("wchar", 0x140005000)
    assert create.value("type") == 0x22 and create.value("characteristics") == 0 and create.value("exclusive") == 0
    assert create.value("missing") is None and create.string("sddl") is None
    link = scan.calls[1]
    assert link.string("link") == StringRef("wchar", 0x140005100)
    assert link.string("target") == StringRef("wchar", 0x140005000)
    secure = scan.calls[3]
    assert secure.string("name") == StringRef("wchar", 0x140005200)
    assert secure.string("sddl") == StringRef("unicode_string", 0x140006000)  # a static UNICODE_STRING
    assert scan.applies_security
    assert scan.init_strings == (StringRef("wchar", 0x140005000), StringRef("wchar", 0x140005100))


def test_scan_kmdf_calls_globals_and_bad_input():
    wdf = {0x10: "WdfDeviceInitAssignName", 0x14: "WdfDeviceInitAssignSDDLString", 0x18: "WdfDeviceCreateSymbolicLink",
           0x1C: "WdfDeviceInitSetCharacteristics", 0x20: "WdfDeviceInitSetExclusive"}
    table = E("LOAD", src=P(0x5100))
    body = (
        E("CALL", 0x8, output=(), dest=I("RtlInitUnicodeString"), params=(P(0x140007000), P(0x140005300))),
        E("CALL", 0x10, output=(), dest=table, params=(C(0), V(RDX), P(0x140007000))),
        E("CALL", 0x14, output=(), dest=table, params=(C(0), V(RDX), P(0x140006000))),
        E("CALL", 0x18, output=(), dest=table, params=(C(0), V(RDX), C(5))),          # unresolvable string
        E("CALL", 0x1C, output=(), dest=table, params=(C(0), V(RDX), C(0x100), C(1))),
        E("CALL", 0x20, output=(), dest=table, params=(C(0), V(RDX))),                # too few parameters
        E("CALL", 0x24, output=(), dest=I("RtlInitUnicodeString"), params=(V(RCX), C(5))),  # not a pointer
    )
    scan = scan_device_setup(ILFunction(0x1000, "AddDevice", (), body), 4, wdf)
    by_api = {c.api: c for c in scan.calls}
    assert by_api["WdfDeviceInitAssignName"].string("name") == StringRef("wchar", 0x140005300)
    assert by_api["WdfDeviceInitAssignSDDLString"].string("sddl") == StringRef("unicode_string", 0x140006000)
    assert by_api["WdfDeviceCreateSymbolicLink"].strings == ()
    assert by_api["WdfDeviceInitSetCharacteristics"].value("characteristics") == 0x100
    assert by_api["WdfDeviceInitSetExclusive"].values == ()
    with pytest.raises(TypeError):
        scan_device_setup("nope")  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        scan_device_setup(ILFunction(0), 3)


def test_scan_tracks_constants_and_kills():
    body = (
        E("SET_VAR", 0x10, dest=RDX, src=C(0x22)),
        E("SET_VAR", 0x14, dest=RCX, src=C(0x100)),
        E("CALL", 0x18, output=(RCX,), dest=I("KeQueryTimeIncrement"), params=()),
        E("CALL", 0x1C, output=(), dest=I("IoCreateDevice"), params=(V(DRIVER), C(0), C(0), V(RDX), V(RCX), C(0))),
        E("SET_VAR", 0x20, dest="bad", src=C(1)),
        E("STORE", 0x24, dest=V(RCX), src=C(1)),
        E("INTRINSIC", 0x28, output=(RDX,), intrinsic="__cpuid", params=()),
    )
    (call,) = scan_device_setup(ILFunction(0, "", (), body), 8).calls
    assert call.value("type") == 0x22 and call.value("characteristics") is None


def test_strings():
    assert decode_utf16z("\\Device\\DemoDrv\0junk".encode("utf-16-le")) == "\\Device\\DemoDrv"
    with pytest.raises(ParseError):
        decode_utf16z("no terminator".encode("utf-16-le"))
    with pytest.raises(ParseError):
        decode_utf16z(b"\x00\xd8\x00\x00")  # lone surrogate
    with pytest.raises(ParseError):
        decode_utf16z("a\x01\0".encode("utf-16-le"))
    with pytest.raises(ParseError):
        decode_utf16z(b"a\x00\x00\x00", max_chars=0)
    with pytest.raises(ParseError):
        decode_utf16z(12)  # type: ignore[arg-type]
    raw = (24).to_bytes(2, "little") + (26).to_bytes(2, "little") + bytes(4) + (0x140005000).to_bytes(8, "little")
    assert parse_unicode_string(raw, 8) == (24, 0x140005000)
    raw32 = (4).to_bytes(2, "little") + (6).to_bytes(2, "little") + (0x405000).to_bytes(4, "little")
    assert parse_unicode_string(raw32, 4) == (4, 0x405000)
    for bad in (b"\x03\x00\x04\x00" + bytes(12), b"\x08\x00\x04\x00" + bytes(12), b"\x01"):
        with pytest.raises(ParseError):
            parse_unicode_string(bad, 8)
    with pytest.raises(ParseError):
        parse_unicode_string(raw, 2)
    assert decode_counted("Demo".encode("utf-16-le"), 8) == "Demo"
    for data, length in ((b"ab", 3), (b"ab", 4), (b"ab", -2)):
        with pytest.raises(ParseError):
            decode_counted(data, length)


@pytest.mark.parametrize("link,expected", [
    ("\\DosDevices\\ExampleDriverLink", "\\\\.\\ExampleDriverLink"),
    ("\\??\\Global\\Foo", "\\\\.\\Foo"), ("\\DosDevices\\Global\\Bar", "\\\\.\\Bar"), ("\\GLOBAL??\\Baz", "\\\\.\\Baz"),
    ("\\Device\\Foo", None), ("\\??\\", None), (5, None),
])
def test_user_mode_path(link, expected):
    assert user_mode_path(link) == expected


@pytest.mark.parametrize("sddl,level,principals", [
    ("D:P(A;;GA;;;SY)(A;;GRGWGX;;;BA)(A;;GRGWGX;;;WD)(A;;GRGWGX;;;RC)", "write", ("WD",)),  # ..._WORLD_RWX_RES_RWX
    ("D:P(A;;GA;;;SY)(A;;GA;;;BA)", "none", ()),                                           # SYS_ALL_ADM_ALL
    ("D:P(A;;GA;;;SY)(A;;GRGX;;;BA)(A;;GR;;;WD)", "read", ("WD",)),
    ("D:P(A;;0x120089;;;AU)", "read", ("AU",)),
    ("D:P(A;;0x40000000;;;BU)", "write", ("BU",)),
    ("D:P(A;;0xZZ;;;BU)(D;;GA;;;WD)(A;;GA;;;S-1-1-0)", "write", ("S-1-1-0",)),
    ("O:BAG:SYD:(A;;GA;;;IU)S:(ML;;NW;;;LW)", "write", ("IU",)),
    ("(A;;GA;;;WD)", "none", ()),
    ("D:P(A;;;;;WD)(bad)", "none", ()),
])
def test_assess_sddl(sddl, level, principals):
    verdict = assess_sddl(sddl)
    assert verdict.low_privilege_access == level and verdict.principals == principals
    assert verdict.has_dacl == ("D:" in sddl)


def test_assess_sddl_rejects_bad_input():
    for bad in (None, "D:" + "x" * 5000):
        with pytest.raises(ParseError):
            assess_sddl(bad)  # type: ignore[arg-type]


def _call(api, address=0, strings=(), values=()):
    return DeviceCall(api, address, 0x1000, tuple(strings), tuple(values))


def test_assess_exposure_default_security_and_secure_open():
    name, link = StringRef("wchar", 1), StringRef("wchar", 2)
    calls = [
        _call("IoCreateDevice", 1, [("name", name)], [("characteristics", 0), ("exclusive", 0)]),
        _call("IoCreateSymbolicLink", 2, [("link", link), ("target", name)]),
        _call("IoRegisterDeviceInterface", 3),
    ]
    strings = {("wchar", 1): "\\Device\\DemoDrv", ("wchar", 2): "\\DosDevices\\DemoDrv"}
    exposure = assess_exposure(calls, strings)
    assert exposure.level == EXPOSURE_WORLD and exposure.default_security
    assert exposure.devices == ("\\Device\\DemoDrv",) and exposure.user_paths == ("\\\\.\\DemoDrv",)
    assert exposure.missing_secure_open == ("\\Device\\DemoDrv",) and exposure.exclusive is False
    assert exposure.interfaces == 1 and not exposure.is_empty
    secured = assess_exposure(calls, strings, applies_security=True)
    assert secured.level == EXPOSURE_UNKNOWN and not secured.default_security


def test_assess_exposure_sddl_verdicts_and_kmdf():
    name, sddl = StringRef("wchar", 1), StringRef("unicode_string", 3)
    restricted = assess_exposure(
        [_call("IoCreateDeviceSecure", 1, [("name", name), ("sddl", sddl)], [("characteristics", FILE_DEVICE_SECURE_OPEN),
                                                                           ("exclusive", 1)])],
        {("wchar", 1): "\\Device\\X", ("unicode_string", 3): "D:P(A;;GA;;;SY)(A;;GA;;;BA)"})
    assert restricted.level == EXPOSURE_RESTRICTED and restricted.exclusive is True
    assert restricted.missing_secure_open == ()
    world = assess_exposure(
        [_call("WdfControlDeviceInitAllocate", 1, [("sddl", sddl)]), _call("WdfDeviceInitAssignName", 2, [("name", name)])],
        {("wchar", 1): "\\Device\\Y", ("unicode_string", 3): "D:P(A;;GA;;;WD)"}, framework="kmdf")
    assert world.level == EXPOSURE_WORLD and world.world_sddl == ("D:P(A;;GA;;;WD)",)
    unresolved = assess_exposure([_call("WdfDeviceInitAssignName", 2, [("name", name)])], {}, framework="kmdf")
    assert unresolved.level == EXPOSURE_UNKNOWN and unresolved.is_empty
    garbage = assess_exposure([_call("IoCreateDeviceSecure", 1, [("sddl", sddl)])], {("unicode_string", 3): "x" * 5000})
    assert garbage.level == EXPOSURE_UNKNOWN  # an unparsable SDDL proves nothing either way
    assert assess_exposure([], {}).level == EXPOSURE_UNKNOWN


def test_many_devices_are_capped_so_the_stored_report_reads_back():
    from driver_triage.core.report import TriageReport

    calls, strings = [], {}
    for i in range(70):
        name, link, sddl = StringRef("wchar", 3 * i), StringRef("wchar", 3 * i + 1), StringRef("unicode_string", 3 * i)
        calls.append(_call("IoCreateDeviceSecure", i, [("name", name), ("sddl", sddl)], [("characteristics", 0)]))
        calls.append(_call("IoCreateSymbolicLink", i, [("link", link), ("target", name)]))
        strings[("wchar", 3 * i)] = f"\\Device\\Dev{i}"
        strings[("wchar", 3 * i + 1)] = f"\\DosDevices\\Dev{i}"
        strings[("unicode_string", 3 * i)] = f"D:P(A;;GA;;;SY)(A;;GR;;;WD)(A;;GA;;;S-1-5-21-{i})"
    exposure = assess_exposure(calls, strings)
    assert exposure.level == EXPOSURE_WORLD
    assert exposure.devices[:2] == ("\\Device\\Dev0", "\\Device\\Dev1") and len(exposure.devices) == 64
    for values in (exposure.links, exposure.user_paths, exposure.sddl, exposure.world_sddl,
                   exposure.missing_secure_open):
        assert len(values) == 64
    assert len(exposure.reasons) <= 16
    report = TriageReport(exposure=exposure)
    assert TriageReport.from_json(report.to_json()).exposure == exposure
