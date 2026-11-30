"""Core fixes: shared-range SDK names, the corroborated known-code whitelist, whole-image
privileged instructions, per-routine findings with pooled mitigations, the handling
callee of a branch, chained x64 unwind data, the manual-comment log and text parity."""

from __future__ import annotations

import json

import pytest

from driver_triage.core.annotations import AnnotationLog
from driver_triage.core.errors import ParseError
from driver_triage.core.exposure import DeviceExposure
from driver_triage.core.flow import HandlerFacts, analyze_function, framework_seeds, is_helper_callee
from driver_triage.core.graph import select_candidates
from driver_triage.core.il import ILExpr, ILFunction, ILVar
from driver_triage.core.ioctl import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    SHARED_RANGE_NOTE,
    ctl_code,
    decode_ioctl,
    heuristic_confidence,
    ioctl_symbol,
    is_known_ioctl,
    is_plausible_ioctl,
    is_standard_range,
    known_ioctl_names,
    sdk_ioctl_names,
)
from driver_triage.core.pe import in_except_scope, parse_scope_tables
from driver_triage.core.report import AppliedChanges, CallbackEntry, TriageReport, WdfCallSite, render_markdown, render_text
from driver_triage.core.risk import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    HandlerInfo,
    IntrinsicSite,
    assess_risk,
)
from driver_triage.core.tables import infer_stride, scan_ioctl_tables
from driver_triage.core.wdf import WdfBindInfo, WdfVersion

# ----------------------------------------------------------------------- IL helpers


def E(op, address=0, size=0, **fields):
    return ILExpr(op, tuple(fields.items()), address, size)


def V(var, size=8):
    return E("VAR", size=size, var=var)


def C(value, size=8):
    return E("CONST", size=size, constant=value)


def P(value, name=None):
    fields = {"constant": value}
    if name is not None:
        fields["name"] = name
    return E("CONST_PTR", size=8, **fields)


def reg(name, storage):
    return ILVar(f"register:0:{storage}", name, "register", storage)


def stack(name, offset):
    return ILVar(f"stack:0:{offset}", name, "stack", offset)


def LOAD(base, offset=0, size=8):
    return E("LOAD", size=size, src=E("ADD", left=base, right=C(offset)) if offset else base)


DEV, IRP, IOSL, RCX, RDX = reg("DeviceObject", 1), reg("Irp", 2), reg("iosl", 3), reg("rcx", 4), reg("rdx", 5)
LOCAL = stack("buffer", -0x40)


def fn(*body, params=(DEV, IRP)):
    return ILFunction(0x1000, "f", tuple(params), tuple(body))


def switch_on_code(*case_body):
    """IoControlCode switch whose case 0x222000 runs ``case_body``."""
    return fn(
        E("SET_VAR", 0x10, dest=IOSL, src=LOAD(V(IRP), 0xB8)),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x18, 4)),
        E("SWITCH", 0x20, condition=V(RCX, 4), cases=(
            E("CASE", 0x30, values=(C(0x222000, 4),), body=E("BLOCK", 0x34, body=tuple(case_body))),
        )),
    )


def branch_callee(*case_body):
    analysis = analyze_function(switch_on_code(*case_body), 8, framework_seeds("wdm"))
    (use,) = [u for u in analysis.candidates if u.value == 0x222000]
    return use.callee


# ------------------------------------------------------- shared/vendor-range SDK names


def test_standard_range_boundaries():
    assert is_standard_range(ctl_code(0x0021, 0x7FF, 0, 0)) and is_standard_range(ctl_code(0x0023, 0, 3, 3))
    assert is_standard_range(ctl_code(0x7FFF, 0x7FF, 0, 0))
    assert not is_standard_range(ctl_code(0x0022, 0x001, 0, 0))   # FILE_DEVICE_UNKNOWN
    assert not is_standard_range(ctl_code(0x8000, 0x001, 0, 0))   # vendor device type
    assert not is_standard_range(ctl_code(0x0007, 0x800, 0, 0))   # Custom function code
    for bad in ("0x70000", True, -1, 1 << 32, None, 1.0):
        assert not is_standard_range(bad)


@pytest.mark.parametrize("code", [0x220003, 0x22000C, 0x8000200C, 0x00042EE0])
def test_shared_range_names_are_only_possible(code):
    info = decode_ioctl(code)
    assert info.sdk_names and info.possible_names == info.sdk_names
    assert info.known_names == () and not info.is_known and not info.is_standard_range
    assert f"[{SHARED_RANGE_NOTE}: {info.sdk_names[0]}" in info.label()
    assert known_ioctl_names(code) == () and not is_known_ioctl(code) and sdk_ioctl_names(code) == info.sdk_names
    assert ioctl_symbol(code) == f"IOCTL_{code:08X}"  # the enum never calls a vendor code IOCTL_LAMP_SET_MODE


def test_standard_names_stay_known():
    info = decode_ioctl(0x002D1400)
    assert info.is_standard_range and info.known_names == ("IOCTL_STORAGE_QUERY_PROPERTY",)
    assert info.possible_names == () and info.label().endswith("[IOCTL_STORAGE_QUERY_PROPERTY]")
    assert decode_ioctl(0x222003).possible_names == () and decode_ioctl(0x222003).label() == decode_ioctl(0x222003).summary()
    assert sdk_ioctl_names(True) == () and sdk_ioctl_names("x") == () and sdk_ioctl_names(0x222003) == ()


def test_vendor_method_neither_code_with_sdk_collision_keeps_high_severity():
    vendor = assess_risk([decode_ioctl(0x220003)], {})
    (finding,) = vendor.by_category("method_neither")
    assert finding.severity == SEVERITY_HIGH and finding.title == "METHOD_NEITHER IOCTL 0x00220003"
    assert "IOCTL_BTHHFP_GET_DEVICEOBJECT (possible SDK name (shared/vendor range))" in finding.detail
    assert "documented Microsoft code" not in finding.detail
    (any_access,) = vendor.by_category("file_any_access")
    assert any_access.severity == SEVERITY_MEDIUM and "by design" not in any_access.detail
    world = assess_risk([decode_ioctl(0x220003)], {}, exposure=DeviceExposure(level="world"))
    assert world.by_category("file_any_access")[0].severity == SEVERITY_HIGH
    documented = assess_risk([decode_ioctl(0x00090073)], {})  # FSCTL_GET_RETRIEVAL_POINTERS
    assert documented.by_category("method_neither")[0].severity == SEVERITY_MEDIUM
    assert documented.by_category("file_any_access")[0].severity == SEVERITY_INFO


def test_report_name_column_marks_possible_names():
    from driver_triage.core.report import IoctlSite

    report = TriageReport(ioctls=(IoctlSite(0x22000C, 0x1010, 0x1000, "cmp", "high"),
                                  IoctlSite(0x2D1400, 0x1020, 0x1000, "cmp", "high")))
    md = render_markdown(report)
    assert "IOCTL\\_GNSS\\_SEND\\_DRIVERCOMMAND \\(possible SDK name \\(shared/vendor range\\)\\)" in md
    assert "| IOCTL\\_STORAGE\\_QUERY\\_PROPERTY |" in md
    text = render_text(report)
    assert "[possible SDK name (shared/vendor range): IOCTL_GNSS_SEND_DRIVERCOMMAND (+1)]" in text


# ---------------------------------------------------------- corroborated whitelist


def test_heuristic_confidence_never_lifts_low_shapes():
    assert heuristic_confidence(0x00010000) == CONFIDENCE_LOW          # IOCTL_BEEP_SET, zero low word
    assert heuristic_confidence(0x00220000) == CONFIDENCE_LOW
    assert heuristic_confidence(0x002D1400) == CONFIDENCE_HIGH         # documented, medium shape
    assert heuristic_confidence(0x0022000C) == CONFIDENCE_MEDIUM       # shared-range name does not lift it
    assert heuristic_confidence(0x00222003) == CONFIDENCE_HIGH         # Custom function code
    assert heuristic_confidence(0) is None and heuristic_confidence("x") is None


@pytest.mark.parametrize("code", [0x00010000, 0x00070000, 0x00090000, 0x00560000, 0x00590000])
def test_known_zero_low_word_codes_need_corroboration(code):
    assert not is_plausible_ioctl(code) and is_plausible_ioctl(code, corroborated=True)
    assert is_plausible_ioctl(code, strict=False)


def test_shared_range_codes_are_never_whitelisted():
    assert not is_plausible_ioctl(0x00220000, corroborated=True)  # FILE_DEVICE_UNKNOWN: a vendor value
    assert is_plausible_ioctl(0x00220000, strict=False)


def test_unrelated_compare_is_not_an_ioctl_in_heuristic_mode():
    x = reg("x", 9)
    body = fn(E("IF", 0x10, condition=E("CMP_E", size=4, left=V(x, 4), right=C(0x10000, 4)),
                true=E("NOP"), false=E("NOP")),
              E("IF", 0x20, condition=E("CMP_E", size=4, left=V(x, 4), right=C(0x222003, 4)),
                true=E("NOP"), false=E("NOP")))
    analysis = analyze_function(body, 8, {})  # no IoControlCode data flow at all
    selected = select_candidates([(0x1000, u) for u in analysis.candidates], [])
    assert selected.mode == "heuristic" and [u.value for _, u in selected.uses] == [0x222003]
    loose = analyze_function(body, 8, {}, strict=False)
    assert {u.value for u in loose.candidates} == {0x10000, 0x222003}  # non-strict keeps it (low confidence)


def test_documented_code_compared_with_ioctl_control_code_is_kept():
    body = fn(E("SET_VAR", 0x10, dest=IOSL, src=LOAD(V(IRP), 0xB8)),
              E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x18, 4)),
              E("IF", 0x18, condition=E("CMP_E", size=4, left=V(RCX, 4), right=C(0x70000, 4)),
                true=E("NOP"), false=E("NOP")))
    (use,) = analyze_function(body, 8, framework_seeds("wdm")).candidates
    assert use.value == 0x70000 and use.derived


def _table_blob(codes, handlers, stride=16):
    blob = bytearray(stride * (len(codes) + 1))
    for index, (code, handler) in enumerate(zip(codes, handlers)):
        blob[index * stride:index * stride + 4] = code.to_bytes(4, "little")
        blob[index * stride + 8:index * stride + 16] = handler.to_bytes(8, "little")
    return bytes(blob)


def test_scanned_tables_do_not_whitelist_low_shapes_but_compared_tables_do():
    handlers = [0x140001000, 0x140001100, 0x140001200]
    blob = _table_blob([0x00010000, 0x00010004, 0x00010008], handlers)
    is_code = lambda address: address in handlers  # noqa: E731
    assert scan_ioctl_tables(blob, 0x140005000, 8, is_code) == []  # only two plausible entries remain
    plausible = _table_blob([0x00010004, 0x00010008, 0x0001000C], handlers)
    assert len(scan_ioctl_tables(plausible, 0x140005000, 8, is_code)[0].entries) == 3
    assert infer_stride(blob, 0, 8) == 16  # a table compared against IoControlCode is corroborated


# ------------------------------------------------------ privileged instructions in the image


def test_image_intrinsics_outside_handlers_are_reported_one_level_lower():
    sites = [IntrinsicSite(0x1400, "__wrmsr", "DriverEntry"), IntrinsicSite(0x1500, "__in_al_dx"),
             IntrinsicSite(0x1600, "__cpuid", "Helper")]
    report = assess_risk([], {}, image_intrinsics=sites)
    by_title = {f.title: f for f in report.by_category("cpu_privileged")}
    msr = by_title["Privileged instruction (MSR write) in the image"]
    assert msr.severity == SEVERITY_MEDIUM and msr.address == 0x1400 and "0x1400 (DriverEntry)" in msr.detail
    port = by_title["Privileged instruction (port input) in the image"]
    assert port.severity == SEVERITY_INFO and port.address == 0x1500
    assert len(by_title) == 2  # cpuid is not privileged


def test_image_intrinsic_reachable_from_a_handler_is_reported_once_at_full_severity():
    facts = HandlerFacts(intrinsics=frozenset({"__wrmsr"}), path_tracked=True)
    handler = HandlerInfo(14, 0x1200, "DispatchDeviceControl", facts)
    report = assess_risk([decode_ioctl(0x222000)], {14: handler}, image_intrinsics=[IntrinsicSite(0x1210, "__wrmsr")])
    (finding,) = report.by_category("cpu_privileged")
    assert finding.severity == SEVERITY_HIGH and "IOCTL handler DispatchDeviceControl" in finding.title
    internal = HandlerInfo(15, 0x1300, "Internal", facts)  # internal-only handlers are not user-reachable
    lowered = assess_risk([], {15: internal}, image_intrinsics=[IntrinsicSite(0x1310, "__wrmsr", "Internal")])
    assert [f.severity for f in lowered.by_category("cpu_privileged")] == [SEVERITY_MEDIUM]


def test_image_intrinsic_site_lists_are_bounded():
    sites = [IntrinsicSite(0x2000 + i, "__outbyte") for i in range(12)]
    (finding,) = assess_risk([], {}, image_intrinsics=sites).findings
    assert finding.severity == SEVERITY_LOW and "(12 site(s))" in finding.detail and " ..." in finding.detail
    assert finding.address == 0x2000


@pytest.mark.parametrize("bad", ["__wrmsr", b"x", 5, [("0x10", "__wrmsr")], [None]])
def test_image_intrinsics_are_validated(bad):
    with pytest.raises(ParseError):
        assess_risk([], {}, image_intrinsics=bad)


@pytest.mark.parametrize("args", [(-1, "__wrmsr"), (True, "__wrmsr"), (1, 5), (1, "__wrmsr", None)])
def test_intrinsic_site_rejects_bad_fields(args):
    with pytest.raises(ParseError):
        IntrinsicSite(*args)


# ------------------------------------------------- several routines serving one major

NEITHER = decode_ioctl(0x222003)


def test_findings_point_at_the_routine_with_the_problem():
    queue = HandlerInfo(14, 0x3000, "EvtIoDeviceControl", HandlerFacts(path_tracked=True), "kmdf")
    in_caller = HandlerInfo(14, 0x3800, "sub_3800 (EvtIoInCallerContext)", HandlerFacts(
        path_tracked=True, referenced_names=frozenset({"WdfRequestRetrieveUnsafeUserInputBuffer"})), "kmdf")
    report = assess_risk([NEITHER], {14: [queue, in_caller]}, handler_codes={0x3000: {0x222003}, 0x3800: set()})
    (critical,) = [f for f in report.findings if f.severity == SEVERITY_CRITICAL]
    assert critical.address == 0x3800 and "EvtIoInCallerContext" in critical.title
    assert "0x00222003" in critical.detail  # the queue's codes are the codes this callback sees


def test_mitigations_are_pooled_across_the_routines_of_one_major():
    probe = HandlerInfo(14, 0x3800, "InCaller", HandlerFacts(
        path_tracked=True, referenced_names=frozenset({"WdfRequestRetrieveUnsafeUserInputBuffer",
                                                       "WdfRequestProbeAndLockUserBufferForRead"})), "kmdf")
    uses = HandlerInfo(14, 0x3000, "Queue", HandlerFacts(
        path_tracked=True, referenced_names=frozenset({"WdfRequestRetrieveUnsafeUserInputBuffer"}),
        reads_system_buffer=True), "kmdf")
    checks = HandlerInfo(14, 0x3400, "Default", HandlerFacts(path_tracked=True, compares_input_length=True), "kmdf")
    report = assess_risk([NEITHER, decode_ioctl(0x222000)], {14: [probe, uses, checks]})
    assert not [f for f in report.findings if f.severity == SEVERITY_CRITICAL]
    assert not report.by_category("system_buffer_unchecked") or all(
        f.severity == SEVERITY_LOW for f in report.by_category("system_buffer_unchecked"))
    observed = report.by_category("probe_observed")
    assert [f.address for f in observed] == [0x3800]  # only the routine that probes says so
    alone = assess_risk([NEITHER, decode_ioctl(0x222000)], {14: [HandlerInfo(14, 0x3000, "Queue", uses.facts, "kmdf")]})
    assert [f.address for f in alone.findings if f.severity == SEVERITY_CRITICAL] == [0x3000]
    assert alone.by_category("system_buffer_unchecked")[0].severity == SEVERITY_MEDIUM


def test_pools_do_not_cross_majors_or_frameworks():
    wdm = HandlerInfo(14, 0x1200, "Dispatch", HandlerFacts(path_tracked=True, reads_type3_input_buffer=True,
                                                           unprobed_sources=frozenset({"type3"})), "wdm")
    other = HandlerInfo(14, 0x3000, "Queue", HandlerFacts(referenced_names=frozenset({"ProbeForRead"})), "kmdf")
    report = assess_risk([NEITHER], {14: [wdm, other]})
    assert [f.address for f in report.findings if f.severity == SEVERITY_CRITICAL] == [0x1200]


# ------------------------------------------------------------- the handling callee


def test_branch_callee_prefers_the_call_receiving_request_data():
    assert branch_callee(
        E("CALL", 0x40, dest=P(0x7000, "WPP_SF_qd"), params=(C(0), V(IRP))),            # tracing, gets the IRP
        E("CALL", 0x44, dest=P(0x7100, "sub_7100"), params=(E("ADDRESS_OF", src=LOCAL), C(0), C(0x40))),
        E("CALL", 0x48, dest=P(0x7200, "Logger"), params=(C(1),)),
        E("CALL", 0x4C, dest=P(0x7300, "sub_7300"), params=(V(IRP),)),                    # receives the IRP
    ) == 0x7300


def test_branch_callee_skips_helpers_and_anonymous_memset():
    assert branch_callee(
        E("CALL", 0x40, dest=P(0x7000, "memset"), params=(E("ADDRESS_OF", src=LOCAL), C(0), C(0x40))),
        E("CALL", 0x44, dest=P(0x7100), params=(E("ADDRESS_OF", src=LOCAL), C(0), C(0x40))),   # unnamed memset
        E("CALL", 0x48, dest=P(0x7200, "j_memcpy"), params=(C(0), C(0), C(4))),
        E("CALL", 0x4C, dest=P(0x7300, "sub_7300"), params=()),
    ) == 0x7300
    named = branch_callee(E("CALL", 0x40, dest=P(0x7400, "ResetDevice"), params=(E("ADDRESS_OF", src=LOCAL), C(0),
                                                                                 C(8))))
    assert named == 0x7400  # a named routine with a memset-like signature is a real handler


def test_branch_callee_is_none_when_only_helpers_are_called():
    assert branch_callee(E("CALL", 0x40, dest=P(0x7000, "WPP_SF_"), params=(V(IRP),)),
                         E("CALL", 0x44, dest=P(0x7100, "DbgPrintEx"), params=(C(0), C(0)))) is None
    assert branch_callee(E("RET", 0x40)) is None


def test_is_helper_callee():
    for name in ("memset", "j_memset", "__imp_DbgPrint", "WPP_SF_qd", "McTemplateK0d_EtwWriteTransfer",
                 "ntoskrnl!RtlStringCbPrintfW", "__security_check_cookie", "j_j_RtlZeroMemory"):
        assert is_helper_callee(name), name
    for name in ("HandleIoctl", "sub_140001000", "", None, 5, "Wpp"):
        assert not is_helper_callee(name), name


# ---------------------------------------------------------- chained unwind data


def _put(image, offset, *values):
    image[offset:offset + 4 * len(values)] = b"".join(v.to_bytes(4, "little") for v in values)


def _chained_image():
    """Primary 0x1000-0x1100 (EHANDLER, unwind 0x2000) with a __try range in its cold
    fragment 0x1800-0x1880 (CHAININFO, unwind 0x2100) and an indirect fragment
    0x1900-0x1980 whose unwind address (0x2201) designates the primary entry."""
    image = bytearray(0x4000)
    rows = [(0x1800, 0x1880, 0x2100), (0x1000, 0x1100, 0x2000), (0x1900, 0x1980, 0x3001)]
    for index, row in enumerate(rows):
        _put(image, 0x3000 + 12 * index, *row)
    _put(image, 0x3100, 0x1000, 0x1100, 0x2000)          # RUNTIME_FUNCTION the indirect entry points at
    rows[2] = (0x1900, 0x1980, 0x3101)
    _put(image, 0x3000 + 24, *rows[2])
    image[0x2000:0x2004] = bytes([1 | (1 << 3), 4, 1, 0])  # EHANDLER, one unwind code (padded to two)
    _put(image, 0x2008, 0x1F00, 3)                         # handler RVA, scope count
    _put(image, 0x2010, 0x1010, 0x1040, 1, 0x1080)         # in the primary range
    _put(image, 0x2020, 0x1810, 0x1840, 1, 0x1850)         # in the cold fragment
    _put(image, 0x2030, 0x1910, 0x1920, 1, 0x1930)         # in the indirect fragment
    image[0x2100:0x2104] = bytes([1 | (4 << 3), 0, 2, 0])  # CHAININFO, two unwind codes
    _put(image, 0x2108, 0x1000, 0x1100, 0x2000)            # chained RUNTIME_FUNCTION after the codes
    return image


def test_scope_tables_follow_chained_and_indirect_unwind_entries():
    image = _chained_image()
    scopes = parse_scope_tables(lambda rva, n: bytes(image[rva:rva + n]), 0x3000, 36, size_of_image=len(image))
    assert {(s.begin, s.end) for s in scopes} == {(0x1010, 0x1040), (0x1810, 0x1840), (0x1910, 0x1920)}
    assert len(scopes) == 3  # the primary's table is read once although three entries lead to it
    assert in_except_scope(0x1820, scopes) and in_except_scope(0x1915, scopes) and not in_except_scope(0x1860, scopes)


def test_scope_outside_every_fragment_still_rejects_the_table():
    image = _chained_image()
    _put(image, 0x2030, 0x1A10, 0x1A20, 1, 0x1A30)  # no fragment covers 0x1A10
    scopes = parse_scope_tables(lambda rva, n: bytes(image[rva:rva + n]), 0x3000, 36, size_of_image=len(image))
    assert scopes == ()


def test_broken_and_cyclic_chains_are_skipped():
    image = _chained_image()
    _put(image, 0x2108, 0x1800, 0x1880, 0x2100)  # the fragment chains to itself
    read = lambda rva, n: bytes(image[rva:rva + n])  # noqa: E731
    scopes = parse_scope_tables(read, 0x3000, 36, size_of_image=len(image))
    assert {(s.begin, s.end) for s in scopes} == set()  # 0x1810 no longer belongs to the function: table rejected
    image = _chained_image()
    _put(image, 0x2108, 0, 0, 0)  # invalid chained entry: the fragment is ignored
    scopes = parse_scope_tables(read, 0x3000, 36, size_of_image=len(image))
    assert scopes == ()  # the cold-fragment scope now lies outside the function
    image = _chained_image()
    scopes = parse_scope_tables(lambda rva, n: bytes(image[rva:rva + n]) if rva != 0x2108 else b"", 0x3000, 36,
                                size_of_image=len(image))
    assert scopes == ()


# ------------------------------------------------------------- manual comment log


def test_annotation_log_manual_comments_roundtrip_and_validation():
    log = AnnotationLog().with_manual_comment(0x1010, 0x1000, "IOCTL x [high confidence]")
    assert not log.is_empty and log.with_manual_comment(0x1010, 0x1000, "IOCTL x [high confidence]") is log
    assert AnnotationLog.from_json(log.to_json()) == log
    legacy = json.loads(AnnotationLog().to_json())
    legacy.pop("manual_comments")
    assert AnnotationLog.from_json(json.dumps(legacy)).manual_comments == ()
    broken = json.loads(log.to_json())
    broken["manual_comments"] = [[1, 2]]
    with pytest.raises(ParseError):
        AnnotationLog.from_json(json.dumps(broken))
    broken["manual_comments"] = [[1, -2, "x"]]
    with pytest.raises(ParseError):
        AnnotationLog.from_json(json.dumps(broken))


# --------------------------------------------------------------- plain-text parity


def test_text_rendering_matches_markdown_content():
    wdf = WdfBindInfo(WdfVersion(1, 15, 0), 444, 0x5100, 0x30, 8, 0x140004100, 0x140005100, 0, offset=0x40)
    report = TriageReport(
        driver_model="KMDF", wdf=wdf, wdf_bind_info_address=0x140005040,
        callbacks=(CallbackEntry("EvtDeviceWdmIrpPreprocess", 0x140003000, "WdfDeviceInitAssignWdmIrpPreprocessCallback",
                                 0x140002000, 14),),
        wdf_calls=(WdfCallSite(0x140002040, 152, "WdfIoQueueCreate", 0x140002000),
                   WdfCallSite(0x140002050, 152, "WdfIoQueueCreate", 0x140002000),
                   WdfCallSite(0x140002060, 75, "WdfDeviceCreate", 0x140002000)),
        exposure=DeviceExposure(level="world", devices=("\\Device\\V",), interfaces=2, exclusive=True),
        applied=AppliedChanges(symbols=1, types_defined=True, enum_displays=3, removed=2,
                               functions_created=(0x140001400, 0x140001500)),
    )
    text = render_text(report)
    for expected in ("WDF_BIND_INFO at 0x140005040: version 1.15.0, FuncCount 444, Size 0x30",
                     "WdfFunctions_01015 at 0x140005100 (RVA 0x5100)",
                     "EvtDeviceWdmIrpPreprocess (IRP_MJ_DEVICE_CONTROL)", "at 0x140002000)",
                     "KMDF call sites resolved: 3", "WdfIoQueueCreate", "device interfaces registered: 2",
                     "exclusive: yes", "1 symbol(s)", "3 enum display(s)", "WDFFUNCTIONS type defined",
                     "2 stale annotation(s) of the previous run removed",
                     "functions created at handler addresses: 0x140001400, 0x140001500"):
        assert expected in text, expected
    assert "Findings are heuristic review pointers" in text
    counts = [line for line in text.splitlines() if line.strip().startswith("WdfIoQueueCreate")]
    assert counts and counts[0].rstrip().endswith("2")
    md = render_markdown(report)
    assert "| WdfIoQueueCreate | 2 |" in md and "Device interfaces registered: 2" in md
    assert "exclusive" not in render_text(TriageReport(exposure=DeviceExposure(level="world", devices=("d",))))


def _read_of(image, missing=()):
    return lambda rva, n: b"" if rva in missing else bytes(image[rva:rva + n])


def test_scope_table_validation_with_fragments():
    image = _chained_image()
    _put(image, 0x2020, 0x1810, 0x1840, 1, 0x1A50)  # jump target outside every fragment
    assert parse_scope_tables(_read_of(image), 0x3000, 36, size_of_image=len(image)) == ()
    image = _chained_image()
    _put(image, 0x2020, 0x1810, 0x1840, 0x7000, 0x1850)  # handler beyond the image
    assert parse_scope_tables(_read_of(image), 0x3000, 36, size_of_image=len(image)) == ()
    image = _chained_image()
    _put(image, 0x2020, 0x1840, 0x1840, 1, 0x1850)  # empty range
    assert parse_scope_tables(_read_of(image), 0x3000, 36, size_of_image=len(image)) == ()
    # the chain resolves but the primary's scope records cannot be read
    image = _chained_image()
    assert parse_scope_tables(_read_of(image, {0x2010}), 0x3000, 36, size_of_image=len(image)) == ()


def test_scope_table_total_is_bounded(monkeypatch):
    from driver_triage.core import pe

    image = _chained_image()
    _put(image, 0x2030, 0x1050, 0x1060, 1, 0x1070)  # every scope in the two entries read below
    monkeypatch.setattr(pe, "MAX_RUNTIME_FUNCTIONS", 2)
    scopes = parse_scope_tables(_read_of(image), 0x3000, 24, size_of_image=len(image))
    assert len(scopes) == 3  # collection stops once the bound is exceeded


def test_text_ioctl_rows_show_uses_and_callee_names():
    from driver_triage.core.report import IoctlSite
    from driver_triage.core.risk import HandlerInfo as Handler

    sites = (IoctlSite(0x222003, 0x1010, 0x1000, "cmp", "high", 14, True, 0x1020, 0x2000),
             IoctlSite(0x222003, 0x1030, 0x1000, "case", "high", 14, True))
    report = TriageReport(ioctls=sites, handlers=(Handler(14, 0x2000, "Worker"),))
    line = next(line for line in render_text(report).splitlines() if "0x00222003 =" in line)
    assert "calls 0x2000 Worker" in line and line.endswith("2 use(s))")


def test_render_text_sanitises_reloaded_exposure_reasons_and_options():
    # Reasons and option names are plain strings once a saved report is reloaded, so a crafted JSON report must
    # not be able to smuggle terminal escape sequences / line breaks into the plain-text rendering.
    hostile = "grants \x1b[2Jworld\r\nFAKE: line\x07"
    original = TriageReport(exposure=DeviceExposure(level="world", devices=("d",), reasons=(hostile, "x" * 500)),
                            options=(("opt\x1b]0;t\x07", True),))
    report = TriageReport.from_json(original.to_json())
    assert report.exposure.reasons[0] == hostile  # the parser keeps the data; the renderer neutralises it
    text = render_text(report)
    assert "\x1b" not in text and "\r" not in text and "\x07" not in text
    assert "FAKE: line" not in text.splitlines()
    line = next(entry for entry in text.splitlines() if entry.startswith("Device exposure: world ("))
    assert "grants  [2Jworld  FAKE: line " in line
    assert line.endswith("...)") and len(line) <= len("Device exposure: world ()") + 400
    options = next(entry for entry in text.splitlines() if entry.startswith("Options:"))
    assert options == "Options:      opt ]0;t =true"
    # generated (control-free, short) reasons are rendered verbatim
    plain = render_text(TriageReport(exposure=DeviceExposure(level="world", devices=("d",), reasons=("a", "b"))))
    assert "Device exposure: world (a; b)" in plain
