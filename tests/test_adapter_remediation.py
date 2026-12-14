"""Regression tests: stale stored reports, outdated tags at a still-tagged address, the
IL cache budget and the IOCTL table reader's cancellation and section reads."""

from __future__ import annotations

import pytest
from _samples import WDM, build_wdm_x64_view

from driver_triage import bn_adapter
from driver_triage.bn_adapter import (
    TAG_TYPE_RISK,
    AnalysisCancelled,
    ILConverter,
    apply_report,
    load_stored_report,
    store_report,
)
from driver_triage.core.flow import HandlerFacts, TableRef
from driver_triage.core.options import AnalysisOptions
from driver_triage.core.report import TriageReport
from driver_triage.core.risk import HandlerInfo, RiskFinding, RiskReport


def test_a_report_that_cannot_be_stored_never_leaves_the_previous_one_behind():
    bv = build_wdm_x64_view()
    assert store_report(bv, TriageReport(view_name="OLD-RUN")) is True
    unreadable = TriageReport(view_name="NEW-RUN", notes=tuple(f"n{i}" for i in range(300)))
    assert store_report(bv, unreadable) is False
    assert load_stored_report(bv) is None  # not OLD-RUN presented as the current result


def test_a_report_with_an_over_long_referenced_name_is_stored():
    bv = build_wdm_x64_view()
    assert store_report(bv, TriageReport(view_name="OLD-RUN")) is True
    facts = HandlerFacts(referenced_names=frozenset({"X" * 300}))
    new = TriageReport(view_name="NEW-RUN", handlers=(HandlerInfo(14, 0x1000, "h", facts, "wdm"),))
    assert store_report(bv, new) is True
    assert load_stored_report(bv).view_name == "NEW-RUN"


def _risk_report(*findings: RiskFinding) -> TriageReport:
    return TriageReport(risk=RiskReport(tuple(findings), 10, "high"))


def test_an_outdated_risk_tag_is_removed_while_another_stays_at_the_same_address():
    bv = build_wdm_x64_view()
    address = WDM["DeviceControl"]
    critical = RiskFinding("critical", "probe", "Unprobed X", "d", None, address)
    medium = RiskFinding("medium", "buffer", "SystemBuffer Y", "d", None, address)
    apply_report(bv, _risk_report(critical, medium))
    func = bv.get_function_at(address)
    texts = {t.data for t in func.function_tag_list if t.type.name == TAG_TYPE_RISK}
    assert texts == {"[CRITICAL] Unprobed X", "[MEDIUM] SystemBuffer Y"}
    second = apply_report(bv, _risk_report(medium))
    texts = {t.data for t in func.function_tag_list if t.type.name == TAG_TYPE_RISK}
    assert texts == {"[MEDIUM] SystemBuffer Y"}
    assert second.removed >= 1
    # an unchanged re-run removes nothing
    assert apply_report(bv, _risk_report(medium)).removed == 0
    # the stale-annotation switch still governs it
    apply_report(bv, _risk_report(critical, medium))
    apply_report(bv, _risk_report(medium), AnalysisOptions(remove_stale_annotations=False))
    assert len([t for t in func.function_tag_list if t.type.name == TAG_TYPE_RISK]) == 2


def test_outdated_address_and_data_tags_are_pruned_by_text():
    bv = build_wdm_x64_view()
    func = bv.get_function_at(WDM["DeviceControl"])
    inner = WDM["DeviceControl"] + 0x20
    bv.create_tag_type(TAG_TYPE_RISK, "!")
    func.add_tag(TAG_TYPE_RISK, "old", inner)
    func.add_tag(TAG_TYPE_RISK, "new", inner)
    func.add_tag("Other", "kept", inner)
    assert bn_adapter._prune_tags(bv, inner, WDM["DeviceControl"], TAG_TYPE_RISK, "address", {"new"}) == 1
    assert [t.data for t in func.get_tags_at(inner)] == ["new"]
    bv.add_tag(0x5000, TAG_TYPE_RISK, "old data")
    bv.add_tag(0x5000, TAG_TYPE_RISK, "new data")
    assert bn_adapter._prune_tags(bv, 0x5000, 0, TAG_TYPE_RISK, "data", {"new data"}) == 1
    assert [t.data for t in bv.get_tags_at(0x5000)] == ["new data"]
    assert bn_adapter._prune_tags(bv, 0x5000, 0x7777, TAG_TYPE_RISK, "address", set()) == 0  # no function


def test_il_cache_budget_bounds_python_memory():
    # about 350 to 400 bytes of Python heap per converted node: keep the cache near 200 MB
    assert bn_adapter._CACHE_NODE_LIMIT * 400 <= 256 * 1024 * 1024
    assert ILConverter(build_wdm_x64_view())._cached_nodes == 0


def _context(bv, cancelled=None):
    return bn_adapter._Context(bv, AnalysisOptions(), ILConverter(bv), 8, None, cancelled)


def test_table_sites_poll_cancellation_read_each_table_once_and_sections_once(monkeypatch):
    bv = build_wdm_x64_view()
    region_reads = []
    real_regions = bn_adapter._regions

    def counting_regions(view, code=None):
        region_reads.append(code)
        return real_regions(view, code)

    reads = []

    def fake_read_table(read, base, stride, code_offset, pointer_size, is_code):
        reads.append((base, stride, code_offset))
        for address in range(0x10):  # a table entry probes several pointer slots
            is_code(0x9000 + address)
        return None

    monkeypatch.setattr(bn_adapter, "_regions", counting_regions)
    monkeypatch.setattr(bn_adapter, "read_ioctl_table", fake_read_table)
    polls = []
    ctx = _context(bv, lambda: polls.append(1) and False)
    spec = bn_adapter._Spec(14, WDM["DeviceControl"], "wdm", "DeviceControl", ())
    refs = [(WDM["DeviceControl"], TableRef(0x100 + i, 0x5000, 0x10, 0)) for i in range(5)]
    refs.append((WDM["DeviceControl"], TableRef(0x200, 0x6000, 0x10, 0)))
    assert bn_adapter._table_sites(ctx, spec, refs) == []
    assert reads == [(0x5000, 0x10, 0), (0x6000, 0x10, 0)]
    assert region_reads == [True]  # code sections read once, not per probed address
    assert len(polls) == len(refs)
    # a second handler reuses the cached code sections
    bn_adapter._table_sites(ctx, spec, refs[:1])
    assert region_reads == [True]


def test_table_sites_can_be_cancelled():
    bv = build_wdm_x64_view()
    ctx = _context(bv, lambda: True)
    spec = bn_adapter._Spec(14, WDM["DeviceControl"], "wdm", "DeviceControl", ())
    with pytest.raises(AnalysisCancelled):
        bn_adapter._table_sites(ctx, spec, [(WDM["DeviceControl"], TableRef(0x100, 0x5000, 0x10, 0))])


def test_is_code_address_uses_given_regions():
    bv = build_wdm_x64_view()
    assert bn_adapter._is_code_address(bv, 0x123, [(0x100, 0x100)]) is True
    assert bn_adapter._is_code_address(bv, 0x223, [(0x100, 0x100)]) is False
    assert bn_adapter._is_code_address(bv, WDM["DeviceControl"], []) is True
