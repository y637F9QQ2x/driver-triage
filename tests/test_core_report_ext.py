"""Report v2 fields, v1 compatibility and the richer Markdown/text rendering."""

from __future__ import annotations

import json

import pytest
from _samples import sample_report

from driver_triage.core import ioctl_names
from driver_triage.core.dispatch import DispatchEntry, DispatchTable, DriverObjectStore
from driver_triage.core.errors import ParseError
from driver_triage.core.exposure import DeviceExposure
from driver_triage.core.flow import BranchFacts, HandlerFacts
from driver_triage.core.ioctl import (
    KNOWN_IOCTL_NAMES,
    decode_ioctl,
    ioctl_symbol,
    is_known_ioctl,
    is_plausible_ioctl,
    known_ioctl_name,
    known_ioctl_names,
)
from driver_triage.core.report import (
    AppliedChanges,
    CallbackEntry,
    IoctlSite,
    TriageReport,
    render_markdown,
    render_text,
)
from driver_triage.core.risk import HandlerInfo, RiskFinding, RiskReport


def rich_report(**overrides):
    dispatch = DispatchTable(
        8,
        entries=(DispatchEntry(0, "IRP_MJ_CREATE", 0x140001100, 0x140001010, True),
                 DispatchEntry(14, "IRP_MJ_DEVICE_CONTROL", 0x140001200, 0x140001018)),
        fast_io_dispatch=0x140007000, fast_io_device_control=0x140001400,
        overwritten=(DriverObjectStore(0xE0, 0x140001900, 0x140001014, fill=False),),
    )
    facts = HandlerFacts(reads_system_buffer=True, compares_input_length=True, path_tracked=True,
                         probed_kinds=frozenset({"type3"}), unprobed_sources=frozenset({"user_buffer"}),
                         intrinsics=frozenset({"__wrmsr"}), probe_sites=frozenset({0x140001234}),
                         zero_min_size_retrievals=frozenset({"WdfRequestRetrieveInputBuffer"}), functions_analyzed=3)
    branch = BranchFacts(input_length_checks=(0x18, 0x20, 0x28, 0x30, 0x38), output_length_checks=(8,),
                         probes=("ProbeForRead",), uses_system_buffer=True)
    values = dict(
        driver_model="WDM", view_name="vendor.sys", entry_points=(0x140001000,), dispatch=dispatch,
        callbacks=(CallbackEntry("EvtDeviceWdmIrpPreprocess", 0x140003000, "WdfDeviceInitAssignWdmIrpPreprocessCallback",
                                 0x140002000, 14),),
        ioctls=(
            IoctlSite(0x00070000, 0x140001230, 0x140001200, "cmp", "high", 14, True, 0x140001300, 0x140001500, branch,
                      "DispatchDeviceControl"),
            IoctlSite(0x00070000, 0x140001240, 0x140001200, "range", "high", 14, True),
            IoctlSite(0x9C402000, 0x140006000, 0x140001200, "table", "high", 15, True, 0x140001600, 0x140001600),
        ),
        handlers=(HandlerInfo(14, 0x140001200, "DispatchDeviceControl", facts, "wdm"),
                  HandlerInfo(14, 0x140001400, "FastIoDeviceControl", None, "fastio")),
        risk=RiskReport((RiskFinding("high", "probe_not_on_path", "t", "d", None, 0x140001200),
                         RiskFinding("info", "device_exposure", "Devices", "x")), 20, "high"),
        notes=("a note",),
        exposure=DeviceExposure(level="world", devices=("\\Device\\Vendor",), links=("\\DosDevices\\Vendor",),
                                user_paths=("\\\\.\\Vendor",), sddl=("D:P(A;;GA;;;WD)",), interfaces=1,
                                missing_secure_open=("\\Device\\Vendor",), exclusive=False, default_security=False,
                                world_sddl=("D:P(A;;GA;;;WD)",), reasons=("an SDDL string grants access",)),
        ioctl_mode="dataflow",
        options=(("max_call_depth", 2), ("strict_ioctl_filter", True)),
        applied=AppliedChanges(renamed=((0x140001200, "sub_140001200", "DispatchDeviceControl"),), comments=4,
                               highlights=1, tags=3, symbols=0, types_defined=True, prototypes=2, enum_displays=1,
                               removed=2, functions_created=(0x140001400,), errors=("could not tag",)),
        subsystem="NATIVE",
    )
    values.update(overrides)
    return TriageReport(**values)


def test_v2_roundtrip_with_every_field():
    report = rich_report()
    text = report.to_json()
    assert TriageReport.from_json(text) == report
    assert TriageReport.from_json(report.to_json(indent=2)) == report
    data = json.loads(text)
    assert data["version"] == 2 and data["dispatch"]["overwritten"][0]["value"] == 0x140001900
    assert data["ioctls"][0]["branch"]["input_length_checks"][0] == 0x18


def test_reads_version_1_documents():
    data = json.loads(sample_report().to_json())
    data["version"] = 1
    for key in ("exposure", "ioctl_mode", "options", "applied", "subsystem"):
        data.pop(key)
    for entry in data["dispatch"]["entries"]:
        entry.pop("via_fill")
    data["dispatch"].pop("overwritten")
    data["dispatch"].pop("fast_io_device_control")
    for callback in data["callbacks"]:
        callback.pop("major")
    for site in data["ioctls"]:
        for key in ("major", "derived", "handler", "callee", "branch", "function_name"):
            site.pop(key)
    for handler in data["handlers"]:
        facts = handler["facts"]
        for key in list(facts):
            if key not in ("reads_user_buffer", "reads_type3_input_buffer", "reads_system_buffer", "reads_mdl_address",
                           "reads_io_control_code", "referenced_names", "functions_analyzed"):
                facts.pop(key)
    old = TriageReport.from_json(json.dumps(data))
    assert old.ioctls[0].derived is False and old.exposure is None and old.options == ()
    data["ioctls"][0]["context"] = "table"  # a v2-only context in a v1 document
    with pytest.raises(ParseError):
        TriageReport.from_json(json.dumps(data))


@pytest.mark.parametrize("path,value", [
    (("ioctl_mode",), "guess"), (("exposure", "level"), "everyone"), (("exposure", "exclusive"), "no"),
    (("options",), {"x" * 70: True}), (("options",), {"a": "text"}), (("options",), {"a": -1}),
    (("options",), {str(i): True for i in range(70)}), (("applied", "renamed"), [{"address": 1}]),
    (("applied", "comments"), -1), (("dispatch", "overwritten"), [{"offset": 1}]),
    (("ioctls",), [{"code": 1}]), (("callbacks",), [{"name": "a", "target": 1, "source": "s", "call_address": 1,
                                                     "major": 99}]),
    (("handlers",), [{"major": 14, "address": 0, "name": "", "framework": "wdm",
                      "facts": {**{k: False for k in ("reads_user_buffer", "reads_type3_input_buffer",
                                                       "reads_system_buffer", "reads_mdl_address",
                                                       "reads_io_control_code")},
                                "referenced_names": [], "functions_analyzed": 1}}]),
])
def test_v2_rejects_invalid_fields(path, value):
    data = json.loads(rich_report().to_json())
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ParseError):
        TriageReport.from_json(json.dumps(data))


def test_markdown_rich_sections():
    md = render_markdown(rich_report(), "Driver Triage: vendor.sys")
    assert "**PE subsystem:** NATIVE" in md
    assert "**Risk level:** HIGH \\(worst finding severity; score 20/100\\)" in md
    assert "_Options: max\\_call\\_depth=2, strict\\_ioctl\\_filter=true_" in md
    assert "`0x140001010` (fill loop)" in md and "| FastIoDeviceControl | `0x140001400` | |" in md
    assert "offset 0xe0 = `0x140001900` at `0x140001014`" in md
    assert "EvtDeviceWdmIrpPreprocess \\(IRP\\_MJ\\_DEVICE\\_CONTROL\\)" in md
    assert "## Control-code handlers" in md and "| fast I/O | - |" in md
    # backslashes are literal inside a code span: the copied path must be the real one
    assert "## Device exposure" in md and "`\\\\.\\Vendor`" in md and "Exclusive: no" in md
    assert "`\\Device\\Vendor`" in md and "`D:P(A;;GA;;;WD)`" in md
    assert "Device interfaces registered: 1" in md
    assert "_Codes are compared against IoControlCode" in md
    row = next(line for line in md.splitlines() if line.startswith("| `0x00070000`"))
    assert "IOCTL\\_DISK\\_GET\\_DRIVE\\_GEOMETRY" in row and "compare, range compare" in row
    assert "`0x140001300` → `0x140001500`" in row and r"in 0x18, 0x20, 0x28, 0x30 \.\.\.; out 0x8" in row
    assert "DEVICE\\_CONTROL" in row
    table_row = next(line for line in md.splitlines() if line.startswith("| `0x9C402000`"))
    assert "dispatch table" in table_row and "INTERNAL\\_DEVICE\\_CONTROL" in table_row
    assert "| HIGH | t | `0x140001200` | d |" in md and "| INFO | Devices | - | x |" in md
    assert "## Applied changes" in md and "2 stale annotation(s) of the previous run removed" in md
    assert "| `0x140001200` | sub\\_140001200 | DispatchDeviceControl |" in md
    assert "Functions created at handler addresses: `0x140001400`" in md and "- could not tag" in md


def test_markdown_code_spans_are_literal_and_cannot_be_closed():
    exposure = DeviceExposure(level="world", devices=("\\Device\\MyDrv", "\\Device\\a`b`c", "   "),
                              links=("\\DosDevices\\MyDrv",), user_paths=("\\\\.\\MyDrv",),
                              sddl=("D:P(A;;GA;;;SY)",), missing_secure_open=("x" * 400,))
    md = render_markdown(rich_report(exposure=exposure))
    line = next(line for line in md.splitlines() if line.startswith("- Device names: "))
    assert line == "- Device names: `\\Device\\MyDrv`, `\\Device\\a'b'c`, -"  # a backtick cannot close the span
    assert "- Symbolic links: `\\DosDevices\\MyDrv`" in md
    assert "- Open from user mode as: `\\\\.\\MyDrv`" in md
    assert "- SDDL: `D:P(A;;GA;;;SY)`" in md
    secure = next(line for line in md.splitlines() if line.startswith("- Created without FILE_DEVICE_SECURE_OPEN: "))
    assert secure.endswith("x" * 297 + "...`") and "x" * 298 not in secure
    for line in md.splitlines():
        if line.startswith(("- Device names", "- Symbolic links", "- Open from user", "- SDDL", "- Created without")):
            assert line.count("`") % 2 == 0


def test_markdown_levels_and_heuristic_mode():
    info = rich_report(risk=RiskReport((RiskFinding("info", "c", "t", "d"),), 0, "info"), ioctl_mode="heuristic",
                       applied=None, exposure=None, options=(), subsystem="")
    md = render_markdown(info)
    assert "NONE \\(informational findings only\\) \\(score 0/100\\)" in md
    assert "heuristic" in md and "## Applied changes" not in md and "## Device exposure" not in md
    none = render_markdown(rich_report(risk=RiskReport((), 0, "none")))
    assert "**Risk level:** NONE \\(score 0/100\\)" in none and "No findings." in none
    empty = TriageReport(risk=RiskReport((), 0, "not assessed"))
    md = render_markdown(empty)
    assert "NOT ASSESSED" in md and "unknown \\(not recognised as a kernel driver\\)" in md


def test_text_rendering_has_markdown_parity():
    text = render_text(rich_report())
    for expected in ("PE subsystem: NATIVE", "Options:      max_call_depth=2, strict_ioctl_filter=true",
                     "Entry point:  0x140001000", "(fill loop)", "FastIoDispatch", "FastIoDeviceControl",
                     "overwritten: offset 0xe0", "Handler: IRP_MJ_DEVICE_CONTROL 0x140001200 DispatchDeviceControl",
                     "[fast I/O, - function(s)]", "Device exposure: world", "user-mode paths: \\\\.\\Vendor",
                     "IOCTL codes: 2 (dataflow)", "[IOCTL_DISK_GET_DRIVE_GEOMETRY]", "handler 0x140001300",
                     "calls 0x140001500", "in-len 0x18", "out-len 0x8", "[HIGH] t @ 0x140001200", "      d",
                     "Applied: 1 function(s) renamed", "renamed 0x140001200: sub_140001200 -> DispatchDeviceControl",
                     "error: could not tag", "Note: a note"):
        assert expected in text, expected
    assert "NOTHING DRIVER-SPECIFIC" in render_text(TriageReport())


def test_known_ioctl_names_table():
    # names of documented codes as published in Microsoft's MIT-licensed windows-sys crate
    assert len(KNOWN_IOCTL_NAMES) > 800 and ioctl_names.SOURCE_VERSION == "0.61.2"
    assert known_ioctl_names(0x00070000) == ("IOCTL_DISK_GET_DRIVE_GEOMETRY",)
    assert known_ioctl_name(0x00090073) == "FSCTL_GET_RETRIEVAL_POINTERS"
    assert known_ioctl_names(True) == () and known_ioctl_names("x") == () and known_ioctl_name(0x222003) is None
    assert is_known_ioctl(0x002D1400) and not is_known_ioctl(0x222003)
    # low-confidence shape: a documented code is kept by the strict filter only with IoControlCode corroboration
    assert not is_plausible_ioctl(0x00070000) and is_plausible_ioctl(0x00070000, corroborated=True)
    assert ioctl_symbol(0x00070000) == "IOCTL_DISK_GET_DRIVE_GEOMETRY" and ioctl_symbol(0x222003) == "IOCTL_00222003"
    info = decode_ioctl(0x00070000)
    assert info.is_known and info.label().endswith("[IOCTL_DISK_GET_DRIVE_GEOMETRY]")
    duplicate = next(code for code, names in KNOWN_IOCTL_NAMES.items() if len(names) > 1)
    assert decode_ioctl(duplicate).label().endswith(f"(+{len(KNOWN_IOCTL_NAMES[duplicate]) - 1})]")
    assert decode_ioctl(0x222003).label() == decode_ioctl(0x222003).summary()
    for code, names in KNOWN_IOCTL_NAMES.items():
        assert 0 <= code <= 0xFFFFFFFF and names and all(n.isidentifier() for n in names)
