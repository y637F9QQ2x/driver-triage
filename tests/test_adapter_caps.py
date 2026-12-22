"""Adapter regression tests: real Function membership, the report-present marker, cancellation
and progress around apply_report, one undo group for prepared handlers, and the warn notes for
caps and unreadable scope data."""

from __future__ import annotations

import contextlib

import binaryninja as bn
import pytest
from _samples import BASE64, WDM, build_wdm_x64_view

from driver_triage import bn_adapter, plugin
from driver_triage.bn_adapter import (
    METADATA_KEY,
    REPORT_PRESENT_KEY,
    AnalysisCancelled,
    ILConverter,
    analyze_view,
    apply_report,
    load_stored_report,
    run_analysis,
    store_report,
)
from driver_triage.core.errors import ParseError
from driver_triage.core.flow import HandlerFacts, TableRef
from driver_triage.core.options import AnalysisOptions
from driver_triage.core.pe import PeHeader, ScopeScan
from driver_triage.core.report import IoctlSite, TriageReport
from driver_triage.core.risk import HandlerInfo
from driver_triage.core.tables import IoctlTable, TableEntry

DATA = BASE64 + 0x4100  # an .rdata table entry, outside every function


def _context(bv, cancelled=None):
    return bn_adapter._Context(bv, AnalysisOptions(), ILConverter(bv), 8, None, cancelled)


# ------------------------------------------------------------- Function membership (B-B1)


def test_the_fake_function_has_the_real_membership_api_only():
    assert not hasattr(bn.Function, "contains") and hasattr(bn.Function, "__contains__")


def test_containing_function_checks_the_hint_and_returns_none_for_data():
    bv = build_wdm_x64_view()
    hint = bv.get_function_at(WDM["DeviceControl"])
    assert bn_adapter._containing_function(bv, WDM["DeviceControl"] + 0x10, hint.start) is hint
    assert bn_adapter._containing_function(bv, DATA, hint.start) is None  # never the hint for a data address
    other = bv.fake_add_function(0x140007000, size=0x40)
    assert bn_adapter._containing_function(bv, 0x140007010, hint.start) is other  # the function that holds it

    class Broken:
        def __contains__(self, value):
            raise RuntimeError("no basic blocks")

    assert bn_adapter._safe_contains(Broken(), 0x10) is False


def test_a_table_entry_in_data_gets_a_view_comment_not_a_hint_function_comment():
    bv = build_wdm_x64_view()
    hint = bv.get_function_at(WDM["DeviceControl"])
    added, start = bn_adapter._add_comment(bv, DATA, "IOCTL table entry", hint.start)
    assert added and start == 0 and bv.get_comment_at(DATA) == "IOCTL table entry"
    assert hint.get_comment_at(DATA) == ""
    report = TriageReport(ioctls=(IoctlSite(0x222003, DATA + 0x10, hint.start, "table", "high"),))
    apply_report(bv, report, AnalysisOptions(rename_handlers=False))
    assert bv.get_comment_at(DATA + 0x10).startswith("IOCTL 0x00222003")
    assert hint.get_comment_at(DATA + 0x10) == ""


# ------------------------------------------------------------- report-present marker (B-B2)


def test_has_report_reads_only_the_small_marker():
    bv = build_wdm_x64_view()
    assert not plugin._has_report(bv)
    assert store_report(bv, TriageReport(view_name="RUN"))
    assert bv.query_metadata(REPORT_PRESENT_KEY) == 1
    asked = []
    real = bv.query_metadata

    def spy(key):
        asked.append(key)
        return real(key)

    bv.query_metadata = spy
    assert plugin._has_report(bv) and asked == [REPORT_PRESENT_KEY]


def test_has_report_accepts_a_report_stored_without_the_marker_and_a_failed_store_clears_both():
    legacy = build_wdm_x64_view()
    legacy.store_metadata(METADATA_KEY, TriageReport().to_json())
    assert plugin._has_report(legacy)
    bv = build_wdm_x64_view()
    assert store_report(bv, TriageReport(view_name="OLD-RUN"))
    assert not store_report(bv, TriageReport(notes=tuple(f"n{i}" for i in range(300))))  # cannot be read back
    assert not plugin._has_report(bv)
    with pytest.raises(KeyError):
        bv.query_metadata(REPORT_PRESENT_KEY)


# ------------------------------------------------------------- cancel and progress around apply (B-B3)


def test_a_cancel_after_the_analysis_applies_and_stores_nothing(monkeypatch):
    bv = build_wdm_x64_view()
    state = {"done": False}
    real = bn_adapter.analyze_view

    def analyse(*args, **kwargs):
        report = real(*args, **kwargs)
        state["done"] = True  # the cancel arrives between the analysis and apply_report
        return report

    monkeypatch.setattr(bn_adapter, "analyze_view", analyse)
    with pytest.raises(AnalysisCancelled):
        run_analysis(bv, cancelled=lambda: state["done"])
    assert bv.undo_log == []  # no undo group was opened: nothing was applied
    assert bv.get_function_at(WDM["DeviceControl"]).name == f"sub_{WDM['DeviceControl']:x}"
    assert load_stored_report(bv) is None


def test_apply_report_tells_progress_each_phase():
    bv = build_wdm_x64_view()
    messages = []
    run_analysis(bv, progress=messages.append)
    assert "applying the results" in messages
    assert {"renaming handlers", "applying prototypes", "adding comments", "defining KMDF types"} <= set(messages)
    assert messages.index("applying the results") < messages.index("renaming handlers")

    def explode(_message):
        raise RuntimeError("status bar gone")

    apply_report(build_wdm_x64_view(), TriageReport(), progress=explode)  # a failing status bar never breaks it


# ------------------------------------------------------------- prepared handlers (B-B4)


def test_created_and_re_enabled_handlers_share_one_undo_group():
    bv = build_wdm_x64_view()
    bv.functions = [f for f in bv.functions if f.start not in (WDM["DeviceControl"], WDM["CreateClose"])]
    pnp = bv.get_function_at(WDM["Pnp"])
    inside = [False]
    events = []
    real_transaction = bv.undoable_transaction

    @contextlib.contextmanager
    def transaction():
        with real_transaction():
            inside[0] = True
            try:
                yield
            finally:
                inside[0] = False

    real_create = bv.create_user_function

    def create(addr, plat=None):
        events.append(("create", addr, inside[0]))
        return real_create(addr, plat)

    class Recording(type(pnp)):
        @property
        def analysis_skipped(self):
            return self.__dict__["_skip"]

        @analysis_skipped.setter
        def analysis_skipped(self, value):
            events.append(("enable", self.start, inside[0]))
            self.__dict__["_skip"] = value

    pnp.__dict__["_skip"] = True
    pnp.__class__ = Recording
    bv.undoable_transaction = transaction
    bv.create_user_function = create
    report = analyze_view(bv)
    assert set(events) == {("create", WDM["DeviceControl"], True), ("create", WDM["CreateClose"], True),
                           ("enable", WDM["Pnp"], True)}
    assert bv.undo_log == ["begin", "commit"] and bv.analysis_waits == 1  # one group, one wait
    assert pnp.analysis_skipped is False
    assert any("Created a function at handler address 0x140001500" in n for n in report.notes)
    assert any("Created a function at handler address 0x140001400" in n for n in report.notes)
    assert any("0x140001600" in n and "re-enabled for this handler" in n for n in report.notes)


# ------------------------------------------------------------- warn notes for caps (A-A3, A-A4, A-A12)


def test_unknown_scopes_leave_probe_sites_not_assessed_and_say_so(monkeypatch):
    bv = build_wdm_x64_view()
    ctx = _context(bv)
    guarded_unknown, outside = WDM["DeviceControl"] + 0x10, WDM["Pnp"] + 0x10
    facts = HandlerFacts(probe_sites=frozenset({guarded_unknown, outside}))
    handlers = [HandlerInfo(14, WDM["DeviceControl"], "h", facts, "wdm")]
    header = PeHeader(0x8664, 1, True, 0x8000, 0x5000, 12)
    scan = ScopeScan((), ((0x1500, 0x1600),), 1, False)
    monkeypatch.setattr(bn_adapter, "scan_scope_tables", lambda *args, **kwargs: scan)
    bn.LOG_RECORDS.clear()
    result = bn_adapter._probes_outside_try(ctx, handlers, BASE64, header)
    assert [address for address, _ in result] == [outside]  # never "outside __try" when unknown
    assert any("at least 1 function(s)" in n and f"0x{guarded_unknown:x}" in n and "not assessed" in n
               for n in ctx.notes)
    assert any(level == "warn" and "not assessed" in text for level, text in bn.LOG_RECORDS)


def test_an_unreadable_exception_directory_is_noted(monkeypatch):
    bv = build_wdm_x64_view()
    ctx = _context(bv)
    facts = HandlerFacts(probe_sites=frozenset({WDM["DeviceControl"] + 0x10}))
    header = PeHeader(0x8664, 1, True, 0x8000, 0x5000, 12)

    def broken(*args, **kwargs):
        raise ParseError("exception directory size is not a multiple of 12")

    monkeypatch.setattr(bn_adapter, "scan_scope_tables", broken)
    assert bn_adapter._probes_outside_try(ctx, [HandlerInfo(14, WDM["DeviceControl"], "h", facts, "wdm")],
                                          BASE64, header) == []
    assert any("was not assessed" in n and "1 ProbeForRead" in n for n in ctx.notes)


def test_a_truncated_dispatch_table_is_noted_as_at_least(monkeypatch):
    bv = build_wdm_x64_view()
    table = IoctlTable(0x140005000, 0x10, 0, (TableEntry(0x222003, 0x140005000, WDM["Helper"]),), True)
    monkeypatch.setattr(bn_adapter, "read_ioctl_table", lambda *args, **kwargs: table)
    ctx = _context(bv)
    spec = bn_adapter._Spec(14, WDM["DeviceControl"], "wdm", "DeviceControl", ())
    sites = bn_adapter._table_sites(ctx, spec, [(WDM["DeviceControl"], TableRef(0x100, 0x140005000, 0x10, 0))])
    assert [site.code for site in sites] == [0x222003]
    assert any("at least 1 entr(y/ies)" in n for n in ctx.notes)


def test_dropped_global_stores_are_noted():
    ctx = _context(build_wdm_x64_view())
    bn_adapter._note_dropped_stores(ctx, 0x140001100, 0, 10)
    assert ctx.notes == []
    bn_adapter._note_dropped_stores(ctx, 0x140001100, 3, 4096)
    assert ctx.notes and "at least 4099 constant stores" in ctx.notes[0]
