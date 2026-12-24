"""Regression tests: stored reports stay readable, the JSON pre-scan is bounded and
branch mapping in analyze_function is cancellable and budgeted."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from driver_triage.core import report as report_mod
from driver_triage.core.dispatch import DispatchTable, DriverObjectStore
from driver_triage.core.errors import ParseError
from driver_triage.core.exposure import DeviceExposure
from driver_triage.core.flow import BranchFacts, HandlerFacts, analyze_function
from driver_triage.core.il import ILExpr, ILFunction, ILVar
from driver_triage.core.report import TriageReport
from driver_triage.core.risk import HandlerInfo, RiskFinding, RiskReport

# ------------------------------------------------------------ report round trip


def test_over_long_and_too_many_referenced_names_still_round_trip():
    names = frozenset({"A" * 300} | {f"Import{i:05d}" for i in range(5000)})
    facts = HandlerFacts(referenced_names=names, intrinsics=frozenset({"I" * 400}))
    report = TriageReport(handlers=(HandlerInfo(14, 0x1000, "h", facts, "wdm"),))
    back = TriageReport.from_json(report.to_json())
    stored = back.handlers[0].facts
    assert len(stored.referenced_names) == 4096
    assert all(len(name) <= 256 for name in stored.referenced_names)
    assert "A" * 256 in stored.referenced_names
    assert stored.intrinsics == frozenset({"I" * 256})


def test_long_finding_text_and_large_counts_still_round_trip():
    finding = RiskFinding("high", "exposure", "T" * 5000, "Devices: " + "d" * 6829, None, 0x1000)
    dispatch = DispatchTable(pointer_size=8, overwritten=tuple(
        DriverObjectStore(0x70, 0x2000 + i, 0x3000 + i) for i in range(5000)))
    report = TriageReport(dispatch=dispatch, risk=RiskReport((finding,), 40, "high"),
                          exposure=DeviceExposure(level="world", interfaces=20_000))
    back = TriageReport.from_json(report.to_json())
    assert back.risk.findings[0].title == "T" * 4096
    assert back.risk.findings[0].detail == ("Devices: " + "d" * 6829)[:4096]
    assert len(back.dispatch.overwritten) == 4096
    assert back.exposure.interfaces == 10_000


def test_reports_within_the_limits_serialise_unchanged():
    facts = HandlerFacts(referenced_names=frozenset({"IoCompleteRequest", "ProbeForRead"}))
    finding = RiskFinding("medium", "c", "title", "detail", 0x222003, 0x1000)
    report = TriageReport(handlers=(HandlerInfo(14, 0x1000, "h", facts, "wdm"),),
                          risk=RiskReport((finding,), 10, "medium"),
                          exposure=DeviceExposure(level="world", interfaces=3))
    data = json.loads(report.to_json())
    assert data["handlers"][0]["facts"]["referenced_names"] == ["IoCompleteRequest", "ProbeForRead"]
    assert data["risk"]["findings"][0]["title"] == "title" and data["exposure"]["interfaces"] == 3
    assert TriageReport.from_json(report.to_json()) == report


# --------------------------------------------------------------- JSON pre-scan


def test_one_huge_string_token_is_rejected_by_the_bounded_pre_scan():
    with pytest.raises(ParseError, match="JSON string too long"):
        TriageReport.from_json('["' + "a" * (report_mod._MAX_JSON_STRING + 10) + '"]')
    # the body match is bounded, so no single regex call walks the whole token
    assert "{0,%d}" % report_mod._MAX_JSON_STRING in report_mod._JSON_STRING_BODY_RE.pattern


def test_pre_scan_still_handles_escapes_brackets_and_unterminated_strings():
    longest = TriageReport(notes=("\U0001F600" * 4096,))  # 12 escaped characters per code point
    assert TriageReport.from_json(longest.to_json()) == longest
    assert TriageReport.from_json(TriageReport(notes=('[[{"\\',)).to_json()).notes == ('[[{"\\',)
    for bad in ('"abc', '"abc\\', '"' + "a" * 100):
        with pytest.raises(ParseError, match="invalid JSON"):
            TriageReport.from_json(bad)
    with pytest.raises(ParseError, match="nested too deeply"):
        TriageReport.from_json("[" * 40 + "]" * 40)
    with pytest.raises(ParseError, match="invalid JSON"):
        TriageReport.from_json('"' + "[" * 40 + '"]]]]')


# ------------------------------------------------------- analyze_function work


def _E(op, address=0, size=0, **fields):
    return ILExpr(op, tuple(fields.items()), address, size)


_RCX = ILVar("register:0:3", "rcx", "register", 3)


def _nested_chain(depth: int, filler: int) -> ILFunction:
    """``depth`` nested ``if (rcx == code)`` statements, each wrapping ``filler`` nodes."""
    inner = _E("NOP")
    for level in reversed(range(depth)):
        address = 0x2000 + level * 0x10
        condition = _E("CMP_E", address, 4, left=_E("VAR", size=4, var=_RCX),
                       right=_E("CONST", size=4, constant=0x222000 + 4 * (level + 1)))
        body = (inner,) + tuple(_E("NOP") for _ in range(filler))
        inner = _E("IF", address, condition=condition, true=_E("BLOCK", address + 4, body=body), false=_E("NOP"))
    return ILFunction(0x1000, "f", (), (inner,))


def test_branch_sub_traversals_share_a_budget_and_poll_cancellation():
    calls = []
    result = analyze_function(_nested_chain(20, 300), 8, max_nodes=10_000, check=lambda: calls.append(1))
    assert not result.truncated  # the function itself fits in max_nodes
    by_value = {use.value: use for use in result.candidates}
    assert len(by_value) == 20
    assert isinstance(by_value[0x222004].branch, BranchFacts)  # outermost branch: within the budget
    unknown = [use for use in by_value.values() if use.branch is None]
    assert unknown and all(use.handler for use in unknown)  # budget spent: handler known, facts unknown
    assert len(calls) >= 2  # polled in the main walk and in the sub-traversals


def test_analyze_function_can_be_cancelled_inside_one_function():
    class Stop(Exception):
        pass

    def check():
        raise Stop()

    with pytest.raises(Stop):
        analyze_function(_nested_chain(4, 5000), 8, check=check)


def test_small_functions_keep_full_branch_facts():
    result = analyze_function(_nested_chain(5, 10), 8)
    assert all(isinstance(use.branch, BranchFacts) for use in result.candidates)
    assert replace(result, candidates=()).truncated is False
