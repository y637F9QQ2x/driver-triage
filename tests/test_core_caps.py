"""Caps and failed reads never drop data silently: each one is flagged so the report can say so."""

from __future__ import annotations

import json
from dataclasses import replace

from _samples import sample_report
from test_core_analysis import ARG1, RAX, RCX, RDX, TABLE, C, E, P, V
from test_core_misc import BASE, _table, is_code, reader

import driver_triage.core.exposure as exposure_module
import driver_triage.core.pe as pe_module
from driver_triage.core.analysis import (
    CallbackHits,
    _MAX_GLOBAL_STORES,
    resolve_wdf_callbacks,
    scan_driver_object_stores,
    scan_wdf_calls,
)
from driver_triage.core.dispatch import DriverObjectStore
from driver_triage.core.exposure import (
    MAX_EXPOSURE_ITEMS,
    DeviceCall,
    DeviceExposure,
    StringRef,
    assess_exposure,
    scan_device_setup,
)
from driver_triage.core.flow import _Collector, _Flow, analyze_function
from driver_triage.core.graph import analyze_handler_graph
from driver_triage.core.il import ILFunction
from driver_triage.core.pe import ScopeRange, ScopeScan, parse_scope_tables, scan_scope_tables
from driver_triage.core.report import MAX_REPORT_JSON, IoctlSite, TriageReport, fit_report
from driver_triage.core.risk import HandlerInfo, RiskFinding, RiskReport
from driver_triage.core.tables import MAX_TABLE_ENTRIES, read_ioctl_table, scan_ioctl_tables
from driver_triage.core.wdf import wdf_table_offset

# ------------------------------------------------------------- KMDF global-store overlay (A-A1)

CONFIG = 0x140020000  # a static WDF_IO_QUEUE_CONFIG
DEVICE_CONTROL = CONFIG + 0x28  # its EvtIoDeviceControl member


def _queue_create(address):
    return E("CALL", address, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
             params=(C(0), C(0), P(CONFIG), C(0), C(0)))


def _store(address, target, value):
    return E("STORE", address, size=8, dest=P(target), src=value)


def _fillers(count):
    return [_store(0x200, 0x140100000 + 8 * i, C(i)) for i in range(count)]


def _hits(body, read_pointer=None):
    fn = ILFunction(0x2000, "AddDevice", (), tuple([E("SET_VAR", 0x10, dest=RAX, src=E("LOAD", src=P(TABLE)))] + body))
    return resolve_wdf_callbacks(fn, scan_wdf_calls(fn, TABLE, 8), 8, read_pointer)


def test_tracked_config_field_is_updated_after_the_global_store_cap():
    body = [_store(0x100, DEVICE_CONTROL, P(0x140003200))] + _fillers(_MAX_GLOBAL_STORES)
    body += [_store(0x300, DEVICE_CONTROL, P(0x140003300)), _queue_create(0x400)]
    hits = _hits(body)
    assert isinstance(hits, CallbackHits) and hits.truncated
    assert [(h.name, h.target) for h in hits] == [("EvtIoDeviceControl", 0x140003300)]  # never the stale 0x3200


def test_tracked_config_field_is_forgotten_after_the_cap_and_never_read_stale():
    body = [_store(0x100, DEVICE_CONTROL, P(0x140003200))] + _fillers(_MAX_GLOBAL_STORES)
    body += [_store(0x300, DEVICE_CONTROL, V(RDX)), _queue_create(0x400)]  # overwritten with an unknown value
    hits = _hits(body, read_pointer=lambda address: 0x140003999)
    assert hits.truncated and list(hits) == []


def test_untracked_store_after_the_cap_is_not_replaced_by_the_file_value():
    body = _fillers(_MAX_GLOBAL_STORES + 1) + [_store(0x300, DEVICE_CONTROL, P(0x140003300)), _queue_create(0x400)]
    hits = _hits(body, read_pointer=lambda address: 0x140003999 if address == DEVICE_CONTROL else None)
    assert hits.truncated and list(hits) == []


def test_below_the_cap_nothing_is_flagged():
    hits = _hits(_fillers(10) + [_store(0x300, DEVICE_CONTROL, P(0x140003300)), _queue_create(0x400)])
    assert not hits.truncated and [h.target for h in hits] == [0x140003300]
    assert not _hits([]).truncated and _hits([]) == ()


# ------------------------------------------------------------- DRIVER_OBJECT global stores (A-A12)


def test_scan_driver_object_stores_counts_dropped_global_stores():
    body = tuple(_store(0x100 + i, 0x140100000 + 8 * i, P(0x140003000 + i)) for i in range(_MAX_GLOBAL_STORES + 3))
    scan = scan_driver_object_stores(ILFunction(0x1000, "DriverEntry", (ARG1,), body), 0, 8)
    assert len(scan.global_stores) == _MAX_GLOBAL_STORES and scan.dropped_global_stores == 3
    small = scan_driver_object_stores(ILFunction(0x1000, "DriverEntry", (ARG1,), body[:5]), 0, 8)
    assert len(small.global_stores) == 5 and small.dropped_global_stores == 0


# ------------------------------------------------------------- dispatch tables (A-A3, A-A6)


def _entries(count, device=0x22):
    return [((device << 16) | 0x2000 | (i << 2), 0x140001100 + 0x10 * (i % 64)) for i in range(count)]


def test_read_ioctl_table_flags_the_entry_cap():
    blob = _table(_entries(8))
    capped = read_ioctl_table(reader(blob), BASE, 16, 0, 8, is_code, max_entries=4)
    assert len(capped.entries) == 4 and capped.truncated
    complete = read_ioctl_table(reader(blob), BASE, 16, 0, 8, is_code)
    assert len(complete.entries) == 8 and not complete.truncated  # ends at the zero terminator


def test_read_ioctl_table_flags_a_failed_or_short_reread():
    blob = _table(_entries(100), trailer=b"")
    calls = []

    def flaky(address, length):
        calls.append(length)
        if len(calls) > 1:
            raise OSError("unreadable")
        return blob[:length]

    table = read_ioctl_table(flaky, BASE, 16, 0, 8, is_code)
    assert len(calls) == 2 and 0 < len(table.entries) < 100 and table.truncated
    short = read_ioctl_table(reader(blob), BASE, 16, 0, 8, is_code)  # the data ends before a terminator
    assert len(short.entries) == 100 and short.truncated


def test_scan_ioctl_tables_flags_max_tables_and_long_tables():
    blob = _table(_entries(3, 0x22), trailer=b"\0" * 32) + _table(_entries(3, 0x23), trailer=b"\0" * 32)
    capped = scan_ioctl_tables(blob, BASE, 8, is_code, max_tables=1)
    assert len(capped) == 1 and capped.capped
    both = scan_ioctl_tables(blob, BASE, 8, is_code)
    assert len(both) == 2 and not both.capped and not any(t.truncated for t in both)
    long_blob = _table(_entries(MAX_TABLE_ENTRIES + 10))
    (long_table,) = scan_ioctl_tables(long_blob, BASE, 8, is_code)
    assert len(long_table.entries) == MAX_TABLE_ENTRIES and long_table.truncated


# ------------------------------------------------------------- __try scope tables (A-A4)


def _scope_image(functions):
    """``functions``: ``(begin, end, unwind, records)``; ``records`` ``None`` writes a chained
    entry that leads nowhere, a list writes a C-specific handler scope table."""
    image = bytearray(0x4000)
    for index, (begin, end, unwind, _records) in enumerate(functions):
        image[0x3000 + 12 * index:0x3000 + 12 * index + 12] = b"".join(
            v.to_bytes(4, "little") for v in (begin, end, unwind))
    for begin, end, unwind, records in functions:
        if records is None:
            image[unwind:unwind + 4] = bytes([1 | (4 << 3), 0, 0, 0])  # chained to an all-zero entry
            continue
        image[unwind:unwind + 4] = bytes([1 | (1 << 3), 0, 0, 0])
        image[unwind + 4:unwind + 8] = (0x1F00).to_bytes(4, "little")
        image[unwind + 8:unwind + 12] = len(records).to_bytes(4, "little")
        for i, record in enumerate(records):
            at = unwind + 12 + 16 * i
            image[at:at + 16] = b"".join(v.to_bytes(4, "little") for v in record)
    image = bytes(image[:0x4000])  # records written past the end are not part of the image
    return lambda rva, length: image[rva:rva + length]


def test_scan_scope_tables_lists_functions_whose_scopes_are_unknown():
    read = _scope_image([(0x1000, 0x1100, 0x2000, [(0x1010, 0x1040, 1, 0x1080)]),
                         (0x1100, 0x1200, 0x2100, None)])
    scan = scan_scope_tables(read, 0x3000, 24, size_of_image=0x4000)
    assert scan.scopes == (ScopeRange(0x1010, 0x1040, 1, 0x1080),) and scan.skipped == 1 and not scan.capped
    assert scan.unknown == ((0x1100, 0x1200),)
    assert scan.is_unknown(0x1150) and not scan.is_unknown(0x1050) and not scan.is_unknown(0x1200)
    assert parse_scope_tables(read, 0x3000, 24, size_of_image=0x4000) == scan.scopes  # the old API is unchanged


def test_scan_scope_tables_lists_unreadable_scope_records():
    read = _scope_image([(0x1000, 0x1100, 0x3FF0, [(0x1010, 0x1040, 1, 0x1080)])])  # records run past the image
    scan = scan_scope_tables(read, 0x3000, 12, size_of_image=0x4000)
    assert scan.scopes == () and scan.unknown == ((0x1000, 0x1100),) and scan.is_unknown(0x1020)


def test_scan_scope_tables_lists_functions_after_the_cap(monkeypatch):
    monkeypatch.setattr(pe_module, "MAX_RUNTIME_FUNCTIONS", 2)
    read = _scope_image([(0x1000, 0x1100, 0x2000, [(0x1010, 0x1020, 1, 0x1080), (0x1030, 0x1040, 1, 0x1080),
                                                    (0x1050, 0x1060, 1, 0x1080)]),
                         (0x1100, 0x1200, 0x2100, [(0x1110, 0x1120, 1, 0x1180)])])
    scan = scan_scope_tables(read, 0x3000, 24, size_of_image=0x4000)
    assert scan.capped and scan.skipped == 1 and scan.unknown == ((0x1100, 0x1200),) and len(scan.scopes) == 3
    assert scan.is_unknown(0x1115)


def test_empty_scope_scan():
    assert scan_scope_tables(lambda rva, n: b"", 0, 0) == ScopeScan() and not ScopeScan().is_unknown(0)


# ------------------------------------------------------------- per-function result caps (A-A2, A-A8)


def _compares(codes, start=0x10):
    return [E("IF", start + 4 * i, condition=E("CMP_E", left=V(RCX, 4), right=C(code, 4))) for i, code in enumerate(codes)]


def test_result_cap_is_flagged_and_known_entries_are_still_upgraded():
    codes = [0x222000, 0x222004, 0x222008]
    assert analyze_function(_compares(codes), 8, max_results=3).capped is False
    capped = analyze_function(_compares(codes), 8, max_results=2)
    assert len(capped.candidates) == 2 and capped.capped
    collector = _Collector(8, _Flow(8), strict=True, wdf_calls={}, max_results=1)
    collector._add(0x222000, 0x10, "cmp", False)
    collector._add(0x222004, 0x14, "cmp", False)  # refused by the cap
    assert collector.capped and len(collector.results) == 1
    collector._add(0x222000, 0x10, "cmp", True)  # an existing key is upgraded to derived
    assert collector.results[(0x222000, 0x10, "cmp")].derived
    collector._partial("device", 0x22, 0x10)
    collector._partial("device", 0x22, 0x10)
    partials = _Collector(8, _Flow(8), strict=True, wdf_calls={}, max_results=1)
    partials._partial("device", 0x22, 0x10)
    partials._partial("device", 0x22, 0x10)
    assert not partials.capped
    partials._partial("device", 0x23, 0x14)
    assert partials.capped and len(partials.partials) == 1


def test_graph_reports_capped_functions():
    codes = [((0x22 + (i >> 11)) << 16) | 0x2000 | ((i & 0x7FF) << 2) for i in range(4097)]
    fn = ILFunction(0x1000, "Dispatch", (), tuple(_compares(codes)))
    result = analyze_handler_graph(0x1000, lambda start: (fn, None) if start == 0x1000 else None)
    assert result.capped == (0x1000,) and len(result.candidates) == 4096
    small = ILFunction(0x1000, "Dispatch", (), tuple(_compares([0x222000])))
    assert analyze_handler_graph(0x1000, lambda start: (small, None)).capped == ()


def _switch(case_body):
    return [E("SWITCH", 0x20, condition=V(RCX, 4), cases=(E("CASE", 0x30, values=(C(0x222000, 4),), body=case_body),))]


def test_branch_larger_than_the_subtree_cap_has_unknown_facts():
    big = E("BLOCK", 0x34, body=tuple(E("NOP", 0x100 + i) for i in range(20_001)))
    analysis = analyze_function(_switch(big), 8)
    (use,) = analysis.candidates
    assert use.handler == 0x34 and use.branch is None and analysis.capped  # never "complete" facts
    small = analyze_function(_switch(E("BLOCK", 0x34, body=(E("NOP", 0x100),))), 8)
    assert small.candidates[0].branch is not None and not small.capped


# ------------------------------------------------------------- device exposure (A-A7)


def test_device_scan_counts_skipped_statements_and_dropped_calls(monkeypatch):
    monkeypatch.setattr(exposure_module, "_MAX_SCAN_STATEMENTS", 5)
    monkeypatch.setattr(exposure_module, "_MAX_DEVICE_CALLS", 2)
    call = E("CALL", 0x10, output=(), dest=P(0x140009000, "IoCreateDevice"), params=())
    fn = ILFunction(0x1000, "DriverEntry", (), (call, call, call, E("NOP", 0x14), E("NOP", 0x18), call, call))
    scan = scan_device_setup(fn, 8)
    assert len(scan.calls) == 2 and scan.dropped_calls == 1 and scan.skipped_statements == 2


def test_assess_exposure_records_cut_lists():
    count = MAX_EXPOSURE_ITEMS + 6
    calls = [DeviceCall("IoCreateDevice", 0x10 + i, 0x1000, (("name", StringRef("wchar", 0x140010000 + 0x100 * i)),))
             for i in range(count)]
    strings = {("wchar", 0x140010000 + 0x100 * i): f"\\Device\\Dev{i}" for i in range(count)}
    exposure = assess_exposure(calls, strings)
    assert len(exposure.devices) == MAX_EXPOSURE_ITEMS and ("device names", count) in exposure.omitted
    assert assess_exposure(calls[:3], strings).omitted == ()
    assert exposure == replace(exposure, omitted=())  # not part of the stored report's identity


# ------------------------------------------------------------- report serialisation (A-A9, A-A11)


def test_to_dict_notes_every_cut():
    base = sample_report()
    stores = tuple(DriverObjectStore(0x70, 0x140001000 + i, 0x140002000 + i) for i in range(4100))
    facts = replace(base.handlers[0].facts, referenced_names=frozenset(f"Name{i}" for i in range(4100)) | {"x" * 300},
                    probe_sites=frozenset(range(0x140001000, 0x140001000 + 4100)))
    report = replace(
        base, dispatch=replace(base.dispatch, overwritten=stores),
        handlers=(HandlerInfo(14, 0x140001500, "Dispatch", facts, "wdm"),),
        risk=RiskReport((RiskFinding("high", "x", "t" * 5000, "d"),), base.risk.score, base.risk.level),
        exposure=DeviceExposure(interfaces=10_005),
    )
    notes = report.to_dict()["notes"]
    text = " ".join(notes)
    assert "4100 overwritten DRIVER_OBJECT stores" in text
    assert "at least 4101 referenced names" in text and "longer than 256 characters" in text
    assert "4100 probe sites" in text and "1 risk finding(s)" in text and "10005 device interface" in text
    again = TriageReport.from_json(report.to_json())  # still readable, and the notes travel with it
    assert set(notes) <= set(again.notes) and len(again.dispatch.overwritten) == 4096
    assert base.to_dict()["notes"] == list(base.notes)  # nothing cut: notes unchanged


def _site(i):
    return IoctlSite(0x222000 | ((i & 0xFFF) << 2), 0x140001000 + i, 0x140001000, "cmp", "high", 14, True,
                     function_name="f" * 400)


def test_fit_report_keeps_the_sites_that_fit_and_says_so():
    report = sample_report()
    assert fit_report(report) is report
    many = replace(report, ioctls=tuple(_site(i) for i in range(200)))
    limit = len(many.to_json()) - 5000
    fitted = fit_report(many, limit)
    assert len(fitted.to_json()) <= limit and 0 < len(fitted.ioctls) < 200
    assert fitted.ioctls == many.ioctls[:len(fitted.ioctls)]
    assert any(f"Only the first {len(fitted.ioctls)} of 200 IOCTL sites are stored" in n for n in fitted.notes)


def test_fit_report_makes_a_large_report_storable():
    report = replace(sample_report(), ioctls=tuple(_site(i) for i in range(20_000)))
    assert len(report.to_json()) > MAX_REPORT_JSON
    fitted = fit_report(report)
    text = fitted.to_json()
    assert len(text) <= MAX_REPORT_JSON
    assert len(TriageReport.from_json(text).ioctls) == len(fitted.ioctls) > 0
    assert json.loads(text)["notes"][0].startswith(f"Only the first {len(fitted.ioctls)} of 20000 IOCTL sites")
