from __future__ import annotations

import pytest

from driver_triage.core.analysis import HandlerFacts
from driver_triage.core.errors import ParseError
from driver_triage.core.ioctl import decode_ioctl
from driver_triage.core.risk import (
    DANGEROUS_IMPORTS,
    LEVEL_NONE,
    PROBE_INDICATORS,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_ORDER,
    HandlerInfo,
    RiskFinding,
    RiskReport,
    assess_risk,
    severity_rank,
)

NEITHER = decode_ioctl(0x222003)      # METHOD_NEITHER, FILE_ANY_ACCESS
NEITHER_RW = decode_ioctl(0x22E00B)   # METHOD_NEITHER, read|write access
BUFFERED_ANY = decode_ioctl(0x222000)
BUFFERED_RW = decode_ioctl(0x9C40E400)


def categories(report: RiskReport):
    return [(f.category, f.severity, f.ioctl) for f in report.findings]


def test_method_neither_is_flagged():
    report = assess_risk([NEITHER], {})
    neither = report.by_category("method_neither")
    assert len(neither) == 1
    assert neither[0].severity == SEVERITY_HIGH
    assert neither[0].ioctl == 0x222003
    assert "arbitrary kernel read/write" in neither[0].detail
    assert "METHOD_NEITHER" in neither[0].detail
    # FILE_ANY_ACCESS on the same code is reported separately and escalated for NEITHER
    any_access = report.by_category("file_any_access")
    assert [(f.severity, f.ioctl) for f in any_access] == [(SEVERITY_MEDIUM, 0x222003)]
    # no handler known -> informational note
    assert report.by_category("handler_not_found")[0].severity == SEVERITY_INFO
    assert report.level == SEVERITY_HIGH


def test_file_any_access_for_buffered_is_low():
    report = assess_risk([BUFFERED_ANY, BUFFERED_RW], {})
    assert categories(report) == [("file_any_access", SEVERITY_LOW, 0x222000)]
    assert report.level == SEVERITY_LOW


def test_unvalidated_user_buffer_in_neither_handler_is_critical():
    facts = HandlerFacts(reads_type3_input_buffer=True, reads_user_buffer=True)
    handler = HandlerInfo(14, 0x1200, "DispatchDeviceControl", facts)
    report = assess_risk([NEITHER, NEITHER_RW], {14: handler})
    critical = report.by_category("unvalidated_user_buffer")
    assert len(critical) == 1 and critical[0].severity == SEVERITY_CRITICAL
    assert critical[0].address == 0x1200
    assert "Type3InputBuffer" in critical[0].detail and "Irp->UserBuffer" in critical[0].detail
    assert "0x00222003" in critical[0].detail and "0x0022E00B" in critical[0].detail
    assert report.level == SEVERITY_CRITICAL
    assert report.findings[0] is critical[0]  # most severe first


def test_probe_suppresses_critical_finding():
    facts = HandlerFacts(reads_type3_input_buffer=True, referenced_names=frozenset({"ProbeForRead"}))
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 0x1200, "", facts)})
    assert not report.by_category("unvalidated_user_buffer")
    probe = report.by_category("probe_observed")
    assert probe and probe[0].severity == SEVERITY_INFO and "ProbeForRead" in probe[0].detail
    assert "0x1200" in probe[0].title  # unnamed handlers are shown by address


def test_no_reads_and_no_probe_is_medium():
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 0x1200, "h", HandlerFacts())})
    finding = report.by_category("no_probe_observed")
    assert finding and finding[0].severity == SEVERITY_MEDIUM


def test_fsctl_handler_and_shared_routines_are_assessed_once():
    facts = HandlerFacts(reads_type3_input_buffer=True)
    shared = HandlerInfo(13, 0x5000, "FsdDispatch", facts)
    report = assess_risk([decode_ioctl(0x00090073)],  # FSCTL_GET_RETRIEVAL_POINTERS (METHOD_NEITHER)
                         {13: shared, 14: HandlerInfo(14, 0x5000, "FsdDispatch", facts)})
    critical = report.by_category("unvalidated_user_buffer")
    assert len(critical) == 1 and critical[0].address == 0x5000
    assert "FsdDispatch" in critical[0].title
    assert report.by_category("handler_not_found") == ()


def test_handler_without_facts_and_internal_device_control():
    report = assess_risk([NEITHER], {15: HandlerInfo(15, 0x1300, "h", None), 14: None})
    assert report.by_category("handler_not_analyzed")[0].address == 0x1300


def test_mmisaddressvalid_is_weak_validation():
    facts = HandlerFacts(reads_user_buffer=True, referenced_names=frozenset({"MmIsAddressValid"}))
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 0x10, "h", facts)})
    assert report.by_category("weak_validation")[0].severity == SEVERITY_LOW
    assert report.by_category("unvalidated_user_buffer")


def test_kmdf_unsafe_buffer_without_probe():
    facts = HandlerFacts(referenced_names=frozenset({"WdfRequestRetrieveUnsafeUserInputBuffer", "WdfRequestWdmGetIrp"}))
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 0x2000, "EvtIoDeviceControl", facts, "kmdf")})
    assert report.by_category("unvalidated_user_buffer")[0].severity == SEVERITY_CRITICAL
    assert report.by_category("raw_irp_access")[0].severity == SEVERITY_MEDIUM
    probed = HandlerFacts(referenced_names=frozenset({"WdfRequestRetrieveUnsafeUserInputBuffer",
                                                     "WdfRequestProbeAndLockUserBufferForRead"}))
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 0x2000, "q", probed, "kmdf")})
    assert not report.by_category("unvalidated_user_buffer")
    assert report.by_category("probe_observed")


def test_no_ioctls_recovered_note():
    report = assess_risk([], {14: HandlerInfo(14, 0x1200, "h", HandlerFacts())})
    assert [f.category for f in report.findings] == ["no_ioctls_recovered"]
    assert report.level == SEVERITY_INFO and report.score == 0


def test_dangerous_imports():
    report = assess_risk([], {}, imports=["__imp_MmMapIoSpace", "ZwTerminateProcess", "ZwTerminateProcess",
                                          "IoCreateDevice", "", None, "ntoskrnl!READ_PORT_UCHAR"])  # type: ignore[list-item]
    names = [(f.category, f.severity, f.title) for f in report.findings]
    # import presence alone is one level below the "reachable from an IOCTL handler" severity
    assert names == [
        ("physical_memory", SEVERITY_MEDIUM, "Imports MmMapIoSpace"),
        ("process_control", SEVERITY_MEDIUM, "Imports ZwTerminateProcess"),
        ("port_io", SEVERITY_INFO, "Imports READ_PORT_UCHAR"),
    ]
    assert all(entry[0] in SEVERITY_ORDER for entry in DANGEROUS_IMPORTS.values())
    assert "ProbeForRead" in PROBE_INDICATORS


def test_empty_and_level_none():
    report = assess_risk([], {})
    assert report.findings == () and report.score == 0 and report.level == LEVEL_NONE
    assert report.counts() == {s: 0 for s in SEVERITY_ORDER}


def test_deterministic_and_duplicate_ioctls():
    handler = {14: HandlerInfo(14, 0x1200, "h", HandlerFacts(reads_user_buffer=True))}
    a = assess_risk([NEITHER, BUFFERED_ANY, NEITHER], handler, imports=["MmMapIoSpace"])
    b = assess_risk([BUFFERED_ANY, NEITHER], dict(handler), imports=("MmMapIoSpace",))
    assert a == b
    assert len(a.by_category("method_neither")) == 1
    ranks = [severity_rank(f.severity) for f in a.findings]
    assert ranks == sorted(ranks)


def test_score_saturates_and_counts():
    many = [decode_ioctl(0x222003 + 4 * i) for i in range(40)]
    imports = list(DANGEROUS_IMPORTS)
    report = assess_risk(many, {14: HandlerInfo(14, 1, "h", HandlerFacts(reads_user_buffer=True))}, imports=imports)
    assert report.score == 100
    assert report.counts()[SEVERITY_HIGH] >= 40


def test_score_formula_small():
    report = assess_risk([NEITHER], {})
    # method_neither (high=20) + file_any_access (medium=8) + handler_not_found (info=0)
    assert report.score == 28


def test_bare_address_handlers_and_validation():
    report = assess_risk([NEITHER], {14: 0x1234})
    assert report.by_category("handler_not_analyzed")[0].address == 0x1234
    for bad in ({99: 0x10}, {"14": 0x10}, {True: 0x10}, {14: "x"}, {14: True}, [(14, 1)]):
        with pytest.raises(ParseError):
            assess_risk([NEITHER], bad)  # type: ignore[arg-type]
    for bad_ioctls in ("abc", b"abc", [0x222003], 5):
        with pytest.raises(ParseError):
            assess_risk(bad_ioctls, {})  # type: ignore[arg-type]


def test_severity_rank_and_sort_key():
    assert severity_rank(SEVERITY_CRITICAL) == 0
    assert severity_rank("bogus") == len(SEVERITY_ORDER)
    finding = RiskFinding(SEVERITY_LOW, "c", "t", "d")
    assert finding.sort_key() == (3, "c", -1, -1, "t")
