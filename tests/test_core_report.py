from __future__ import annotations

import json
import time

import pytest

from _perf import check_budget
from _samples import sample_report

from driver_triage.core.dispatch import DispatchTable
from driver_triage.core.errors import ParseError
from driver_triage.core.ioctl import ioctl_confidence
from driver_triage.core.options import OPTION_LIMITS, AnalysisOptions
from driver_triage.core.report import (
    MAX_JSON_DEPTH,
    MAX_NOTES,
    MAX_REPORT_JSON,
    REPORT_FORMAT,
    REPORT_VERSION,
    IoctlSite,
    TriageReport,
    merge_notes,
    render_markdown,
    render_text,
    sites_from_candidates,
)
from driver_triage.core.risk import HandlerInfo
from driver_triage.core.wdf import WdfBindInfo, WdfVersion


def test_json_roundtrip_is_lossless_and_deterministic():
    report = sample_report()
    text = report.to_json()
    restored = TriageReport.from_json(text)
    assert restored == report
    assert restored.to_json() == text
    assert TriageReport.from_json(text.encode("utf-8")) == report
    data = json.loads(text)
    assert data["format"] == REPORT_FORMAT and data["version"] == REPORT_VERSION


def test_roundtrip_minimal_and_extended_wdf():
    assert TriageReport.from_json(TriageReport().to_json()) == TriageReport()
    extended = WdfBindInfo(WdfVersion(1, 33, 0), 458, None, 0x58, 8, 1, 2, 0, 3, 4, 5, 6, 7, 0)
    report = TriageReport(wdf=extended, pointer_size=8)
    assert TriageReport.from_json(report.to_json()).wdf == extended


def test_helpers():
    report = sample_report()
    assert [i.code for i in report.unique_ioctls()] == [0x222003, 0x9C40E400]
    assert report.callback("EvtIoDeviceControl") == 0x140006000
    assert report.callback("EvtIoRead") is None
    assert report.ioctls[0].info.method_name == "METHOD_NEITHER"


def test_markdown_rendering_and_escaping():
    md = render_markdown(sample_report(), "Driver Triage: t")
    assert md.startswith("# Driver Triage: t\n")
    assert "**Driver model:** KMDF 1\\.15\\.0 \\(FuncCount 444\\)" in md
    assert "| IRP\\_MJ\\_DEVICE\\_CONTROL" not in md  # constant names are emitted verbatim
    assert "| IRP_MJ_DEVICE_CONTROL (0x0e) | `0x140001200` Dispatch\\|Device\\*Control | `0x140001018` |" in md
    assert "| AddDevice | `0x140001500` | |" in md
    # code, name, device type, function, method, access, major, confidence, seen as, function, handler, checks
    assert ("| `0x00222003` |  | FILE\\_DEVICE\\_UNKNOWN | 0x800 | METHOD_NEITHER | FILE\\_ANY\\_ACCESS | - | high | "
            "switch case, compare | Dispatch\\|Device\\*Control | - | - | `0x140001230` | 2 |") in md
    assert "`WdfFunctions_01015` at `0x140005000` (RVA 0x5000)" in md
    assert "| EvtIoDeviceControl | `0x140006000` | WdfIoQueueCreate | `0x140002040` |" in md
    assert "| WdfIoQueueCreate | 1 |" in md
    assert "sample\\<b\\>\\.sys" in md
    assert "note \\[one\\]\\(x\\)" in md
    assert "CRITICAL" in md
    assert md == render_markdown(sample_report(), "Driver Triage: t")


def test_markdown_for_empty_report():
    md = render_markdown(TriageReport())
    assert "No IOCTL codes recovered." in md and "No findings." not in md
    assert "Nothing driver-specific was recovered" in md and "Not assessed" in md
    assert "## WDM dispatch routines" not in md and "## KMDF" not in md


def test_text_rendering():
    text = render_text(sample_report(view_name="a\x00b"))
    assert "Driver model: KMDF 1.15.0 (FuncCount 444)" in text
    assert "IRP_MJ_DEVICE_CONTROL" in text and "-> 0x140001200" in text
    assert "0x00222003 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)" in text
    assert "a b" in text
    assert "Note: second" in text
    assert "EvtIoDeviceControl" in text


def test_long_names_are_truncated():
    handler = HandlerInfo(14, 0x140001200, "x" * 1000)
    md = render_markdown(sample_report(handlers=(handler,)))
    assert "x" * 197 + "\\.\\.\\." in md and "x" * 300 not in md


def _mutate(path, value):
    data = json.loads(sample_report().to_json())
    target = data
    for key in path[:-1]:
        target = target[key]
    if value is KeyError:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return json.dumps(data)


@pytest.mark.parametrize("path,value", [
    (("format",), "other"), (("version",), 3), (("version",), True), (("pointer_size",), 6),
    (("pointer_size",), 16), (("driver_model",), "UMDF"), (("image_base",), -1), (("image_base",), 1.5),
    (("image_base",), KeyError), (("dispatch", "entries"), [{"major": 99, "handler": 1, "store_address": 0}]),
    (("dispatch", "entries"), [{"major": 1, "handler": 1, "store_address": 0}] * 2),
    (("dispatch", "unload"), "x"), (("wdf", "version"), [1, 2]), (("wdf", "version"), [1, 2, -3]),
    (("wdf", "pointer_size"), 5), (("wdf", "extended"), [1, 2]), (("callbacks",), {}),
    (("callbacks",), [{"name": 5}]), (("ioctls",), [{"code": 1, "address": 0, "function": 0, "context": "x",
                                                   "confidence": "high"}]),
    (("ioctls",), [{"code": 2 ** 32, "address": 0, "function": 0, "context": "cmp", "confidence": "high"}]),
    (("handlers",), [{"major": 14, "address": 0, "name": "", "framework": "umdf", "facts": None}]),
    (("handlers",), [{"major": 14, "address": 0, "name": "", "framework": "wdm", "facts": {"reads_user_buffer": 1}}]),
    (("risk", "findings"), [{"severity": "bad"}]), (("risk", "level"), "extreme"), (("risk", "score"), 101),
    (("notes",), ["ok", 5]), (("notes",), "text"), (("entry_points",), [-1]), (("view_name",), "x" * 5000),
    (("wdf_calls",), [{"address": 0, "index": 70000, "name": "a", "function": 0}]),
])
def test_from_json_rejects_invalid_documents(path, value):
    with pytest.raises(ParseError):
        TriageReport.from_json(_mutate(path, value))


@pytest.mark.parametrize("text", [
    "", "{", "[]", "null", "42", "\"string\"", "{\"format\": NaN}", "[" * (MAX_JSON_DEPTH + 1) + "]" * (MAX_JSON_DEPTH + 1),
    "{\"a\":" * 40 + "1" + "}" * 40, "1" * 5000, b"\xff\xfe", None, 12,
])
def test_from_json_rejects_garbage(text):
    with pytest.raises(ParseError):
        TriageReport.from_json(text)


def test_from_json_size_limit_and_deep_nesting_without_recursion_error():
    with pytest.raises(ParseError):
        TriageReport.from_json(" " * (MAX_REPORT_JSON + 1))
    with pytest.raises(ParseError):
        TriageReport.from_json(b" " * (MAX_REPORT_JSON + 1))
    with pytest.raises(ParseError):
        TriageReport.from_json("[" * 100_000)
    # brackets inside strings do not count towards nesting depth
    data = json.loads(TriageReport().to_json())
    data["notes"] = ["[" * 100]
    assert TriageReport.from_json(json.dumps(data)).notes == ("[" * 100,)


@pytest.mark.parametrize("tail", ["", "\\"])
def test_unterminated_escaped_string_is_rejected_in_linear_time(tail):
    # '"' + '\"' * N never closes: the depth pre-scan used to restart at every quote (quadratic)
    text = '"' + '\\"' * 3_000_000 + tail
    assert len(text) <= MAX_REPORT_JSON
    started = time.perf_counter()
    with pytest.raises(ParseError):
        TriageReport.from_json(text)
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)


def test_strings_with_quotes_backslashes_and_brackets_round_trip():
    report = TriageReport(view_name='a"b\\c[d{e\\', notes=('"', "\\", "[{", '\\"]'))
    assert TriageReport.from_json(report.to_json()) == report
    with pytest.raises(ParseError):
        TriageReport.from_json("[" * 40 + "]" * 40)  # JSON nested too deeply


def test_from_dict_requires_object():
    with pytest.raises(ParseError):
        TriageReport.from_dict([])


def test_sites_from_candidates_and_merge_notes():
    class Use:
        def __init__(self, value, address, context):
            self.value, self.address, self.context = value, address, context

    sites = sites_from_candidates([Use(0x222003, 1, "cmp"), Use(3, 2, "cmp")], 0x10, ioctl_confidence)
    assert sites == [IoctlSite(0x222003, 1, 0x10, "cmp", "high")]
    assert merge_notes(["a", "b"], ["b", "", 5, "c"]) == ("a", "b", "c")  # type: ignore[list-item]


def test_merge_notes_caps_count_and_length_so_the_report_reads_back():
    notes = [f"note {i}" for i in range(300)]
    merged = merge_notes(notes)
    assert len(merged) == MAX_NOTES == 256
    assert merged[:255] == tuple(notes[:255]) and merged[-1] == "... 45 more note(s) omitted."
    assert merge_notes(notes[:256]) == tuple(notes[:256])  # exactly at the limit: nothing omitted
    long = merge_notes(["y" * 10_000])
    assert long == ("y" * 4096,)
    for notes_kept in (merged, long):
        report = TriageReport(notes=notes_kept)
        assert TriageReport.from_json(report.to_json()) == report
    with pytest.raises(ParseError):
        TriageReport.from_json(TriageReport(notes=tuple(notes)).to_json())  # what merge_notes prevents


def test_dispatch_default_is_independent():
    assert TriageReport().dispatch == DispatchTable(8)


# ------------------------------------------------------------------------- options


def test_options_defaults_and_validation():
    options = AnalysisOptions()
    assert options.max_call_depth == 2 and options.strict_ioctl_filter and options.max_functions == 400
    assert AnalysisOptions(**options.to_dict()) == options
    for bad in (dict(max_call_depth=7), dict(max_call_depth=-1), dict(max_call_depth=True),
                dict(max_functions=0), dict(max_il_nodes=10), dict(annotate=1), dict(highlight="yes")):
        with pytest.raises(ParseError):
            AnalysisOptions(**bad)


def test_options_from_mapping_clamps_and_ignores():
    options = AnalysisOptions.from_mapping({
        "max_call_depth": 99, "max_functions": -5, "max_il_nodes": 2.5e6, "annotate": False,
        "highlight": "no", "rename_handlers": 0, "unknown": 1, "strict_ioctl_filter": True,
    })
    assert options.max_call_depth == OPTION_LIMITS["max_call_depth"][1]
    assert options.max_functions == OPTION_LIMITS["max_functions"][0]
    assert options.max_il_nodes == 2_500_000
    assert options.annotate is False and options.highlight is True and options.rename_handlers is True
    assert AnalysisOptions.from_mapping({"max_call_depth": float("nan")}).max_call_depth == 2
    assert AnalysisOptions.from_mapping({"max_call_depth": float("inf")}).max_call_depth == 2
    assert AnalysisOptions.from_mapping({"max_call_depth": True}).max_call_depth == 2
    assert AnalysisOptions.from_mapping("nope") == AnalysisOptions()  # type: ignore[arg-type]
