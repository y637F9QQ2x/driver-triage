"""Adapter, plugin, CLI and loader fixes: whole-image privileged-instruction scan,
heuristic confidence, shared-range enum names, the handling callee, one handler row per
routine, manual comments in the annotation log, JSON arrays from the CLI and load errors."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest
from _samples import BASE64, KMDF, WDM, H, M, build_kmdf_x64_view, build_wdm_x64_view, c, var

from driver_triage import bn_adapter, cli, plugin
from driver_triage.bn_adapter import (
    ANNOTATIONS_KEY,
    TAG_TYPE,
    analyze_view,
    apply_report,
    comment_constants_with_count,
    remove_annotations,
)
from driver_triage.core.flow import ConstantUse
from driver_triage.core.report import IoctlSite, TriageReport

REPO_ROOT = Path(__file__).resolve().parents[1]


class Intrinsic:
    """``lowlevelil.ILIntrinsic`` shape (``arch`` + ``index`` + ``name``)."""

    def __init__(self, name):
        self.arch = bn.Architecture()
        self.index = 1
        self.name = name


def _privileged_view():
    bv = build_wdm_x64_view()
    worker = BASE64 + 0x2800  # not reachable from any IOCTL handler
    bv.fake_add_function(worker, "ProgramLstar", auto_named=False, mlil=[
        M("INTRINSIC", worker + 4, output=[], intrinsic=Intrinsic("__wrmsr"), params=[c(0xC0000082)]),
        M("INTRINSIC", worker + 8, output=[], intrinsic="__cpuid", params=[]),
        M("RET", worker + 0x0C, src=[]),
    ])
    bv.fake_add_function(BASE64 + 0x2900, mlil_error=True)  # MLIL unavailable: skipped
    return bv, worker


# ----------------------------------------------------- whole-image intrinsic scan


def test_privileged_instruction_outside_handlers_is_found_by_the_image_scan():
    bv, worker = _privileged_view()
    report = analyze_view(bv)
    (finding,) = report.risk.by_category("cpu_privileged")
    assert finding.title == "Privileged instruction (MSR write) in the image"
    assert finding.severity == "medium" and finding.address == worker + 4 and "(ProgramLstar)" in finding.detail
    clean = analyze_view(build_wdm_x64_view())
    assert clean.risk.by_category("cpu_privileged") == ()


def test_intrinsic_scan_bounds_add_notes(monkeypatch):
    bv, _ = _privileged_view()
    monkeypatch.setattr(bn_adapter, "_INTRINSIC_SCAN_INSTRUCTIONS", 3)
    report = analyze_view(bv)
    assert any("privileged-instruction scan stopped after 3" in note for note in report.notes)
    monkeypatch.setattr(bn_adapter, "_INTRINSIC_SCAN_INSTRUCTIONS", 5_000_000)
    monkeypatch.setattr(bn_adapter, "_INTRINSIC_SCAN_FUNCTIONS", 2)
    report = analyze_view(bv)
    assert any("covered only the first 2 functions" in note for note in report.notes)


def test_intrinsic_scan_survives_broken_il():
    bv, worker = _privileged_view()

    class Broken:
        @property
        def instructions(self):
            raise RuntimeError("IL died")

    class Exploding(list):
        def __iter__(self):
            yield M("INTRINSIC", worker + 0x10, output=[], intrinsic=Intrinsic("__outbyte"), params=[])
            raise RuntimeError("iteration died")

    bv.fake_add_function(BASE64 + 0x2A00).__dict__["_mlil"] = Broken()
    target = bv.fake_add_function(BASE64 + 0x2B00, mlil=[])
    target._mlil._instructions = Exploding()
    titles = {f.title for f in analyze_view(bv).risk.by_category("cpu_privileged")}
    assert titles == {"Privileged instruction (MSR write) in the image",
                      "Privileged instruction (port output) in the image"}


# ------------------------------------------------- confidence and shared-range names


def test_site_confidence_does_not_lift_zero_low_word_codes():
    confidence = bn_adapter._site_confidence
    assert confidence(ConstantUse(0x10000, 0x10, "cmp")) == "low"
    assert confidence(ConstantUse(0x10000, 0x10, "cmp", derived=True)) == "high"
    assert confidence(ConstantUse(0x2D1400, 0x10, "cmp")) == "high"
    assert confidence(ConstantUse(0x22000C, 0x10, "cmp")) == "medium"
    assert confidence(ConstantUse(0x10000, 0x10, "table")) == "high"
    assert confidence(ConstantUse(0, 0x10, "cmp")) is None


def test_enum_and_comments_do_not_give_vendor_codes_sdk_names():
    definition = bn_adapter._enum_definition([0x220030, 0x2D1400])
    assert "IOCTL_00220030 = 0x00220030" in definition and "IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400" in definition
    assert "USBPRINT" not in definition
    bv = build_wdm_x64_view()
    report = TriageReport(ioctls=(IoctlSite(0x220030, WDM["DeviceControl"] + 0x20, WDM["DeviceControl"], "cmp",
                                            "high", 14, True),))
    apply_report(bv, report)
    comment = bv.get_function_at(WDM["DeviceControl"]).get_comment_at(WDM["DeviceControl"] + 0x20)
    assert "possible SDK name (shared/vendor range): IOCTL_USBPRINT_GET_LPT_STATUS" in comment


def test_describe_ioctl_marks_possible_names():
    from driver_triage.core.ioctl import decode_ioctl

    text = plugin.describe_ioctl(decode_ioctl(0x8000200C))
    assert "Known as" not in text and "Possibly:    IOCTL_READ_REGISTERS (possible SDK name" in text
    assert "Possibly" not in plugin.describe_ioctl(decode_ioctl(0x222003))


# ------------------------------------------------------------- handling callee


def _view_with_traced_case():
    bv = build_wdm_x64_view()
    dc = WDM["DeviceControl"]
    wpp, worker = BASE64 + 0x2C00, BASE64 + 0x2D00
    bv.fake_add_function(wpp, "WPP_SF_qd", mlil=[])
    bv.fake_add_function(worker, mlil=[])
    arg2, rcx = var("arg2", 2), var("rcx", 4)
    func = bv.get_function_at(dc)
    case = H("CASE", dc + 0x40, values=[H("CONST", size=4, constant=0x222003)], body=H("BLOCK", dc + 0x44, body=[
        H("CALL", dc + 0x48, dest=H("CONST_PTR", constant=wpp), params=[H("CONST", constant=0), H("VAR", var=arg2)]),
        H("CALL", dc + 0x4C, dest=H("CONST_PTR", constant=worker), params=[H("VAR", var=arg2)]),
    ]))
    func._hlil = bn.HighLevelILFunction(H("BLOCK", dc, body=[
        H("VAR_INIT", dc + 0x08, dest=rcx, src=H("DEREF", size=4, src=H(
            "ADD", left=H("DEREF", size=8, src=H("ADD", left=H("VAR", var=arg2), right=H("CONST", constant=0xB8))),
            right=H("CONST", constant=0x18)))),
        H("SWITCH", dc + 0x30, condition=H("VAR", size=4, var=rcx), default=H("NOP"), cases=[case]),
    ]))
    return bv, wpp, worker


def test_trace_helper_is_not_the_per_ioctl_handler():
    bv, wpp, worker = _view_with_traced_case()
    report = analyze_view(bv)
    callees = {s.callee for s in report.ioctls if s.code == 0x222003 and s.callee is not None}
    assert callees == {worker}
    renamed = dict(apply_report(bv, report).renamed)
    assert renamed.get(worker) == "Ioctl_00222003" and wpp not in renamed
    assert bv.get_function_at(wpp).name == "WPP_SF_qd"


# --------------------------------------------------------- one row per routine


def test_every_kmdf_callback_gets_its_own_handler_row_and_tag():
    from test_adapter_ext import build_kmdf_in_caller_view

    bv, in_caller = build_kmdf_in_caller_view()
    report = analyze_view(bv)
    rows = [(h.address, h.name) for h in report.handlers if h.framework == "kmdf"]
    assert (in_caller, f"sub_{in_caller:x} (EvtIoInCallerContext)") in rows
    assert any(address == KMDF["EvtIoDeviceControl"] for address, _ in rows)
    md = plugin.render_markdown(report)
    assert f"`0x{in_caller:x}`" in md and f"`0x{KMDF['EvtIoDeviceControl']:x}`" in md
    apply_report(bv, report)
    for address in (in_caller, KMDF["EvtIoDeviceControl"]):
        tags = bv.get_function_at(address).function_tag_list
        assert any(t.type.name == TAG_TYPE and t.data == "Handler: IRP_MJ_DEVICE_CONTROL (kmdf)" for t in tags)


# ------------------------------------------------------------ manual comments


def _commentable_view():
    bv = build_wdm_x64_view()
    address = WDM["DeviceControl"] + 0x0C
    bv.arch.instruction_text[address] = ([
        bn.InstructionTextToken(bn.InstructionTextTokenType.IntegerToken, "0x222003", 0x222003)], 5)
    return bv, address


def test_requested_comments_survive_reruns_and_are_removed_on_request():
    bv, address = _commentable_view()
    func = bv.get_function_at(WDM["DeviceControl"])
    found, added = comment_constants_with_count(bv, address)
    assert [c.info.code for c in found] == [0x222003] and added == 1
    line = "IOCTL 0x00222003 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS) [high confidence]"
    assert func.get_comment_at(address) == line
    log = json.loads(bv.query_metadata(ANNOTATIONS_KEY))
    assert log["manual_comments"] == [[address, WDM["DeviceControl"], line]]
    assert comment_constants_with_count(bv, address) == (found, 0)  # nothing new, logged once
    assert len(json.loads(bv.query_metadata(ANNOTATIONS_KEY))["manual_comments"]) == 1
    apply_report(bv, analyze_view(bv))
    apply_report(bv, analyze_view(bv))  # re-run with stale-annotation removal
    assert line in func.get_comment_at(address).splitlines()
    assert remove_annotations(bv) > 0
    assert line not in func.get_comment_at(address).splitlines()
    assert comment_constants_with_count(bv, address + 1) == ([], 0)


def test_user_typed_identical_line_is_not_claimed():
    bv, address = _commentable_view()
    line = "IOCTL 0x00222003 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS) [high confidence]"
    bv.get_function_at(WDM["DeviceControl"]).set_comment_at(address, line)
    assert comment_constants_with_count(bv, address)[1] == 0
    assert json.loads(bv.query_metadata(ANNOTATIONS_KEY))["manual_comments"] == []


def test_comment_here_confirms(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    command = {record.name: record for record in bn.PluginCommand.registered}[plugin.COMMAND_COMMENT_HERE]
    bv, address = _commentable_view()
    assert [i.code for i in command.action(bv, address)] == [0x222003]
    message = bn.INTERACTION.messages[-1][1]
    assert message.startswith(f"Added 1 IOCTL comment line(s) at 0x{address:x}") and "Remove Annotations" in message
    command.action(bv, address)
    assert "already present" in bn.INTERACTION.messages[-1][1]
    assert any(level == "info" and "commented" in text for level, text in bn.LOG_RECORDS)


def test_comment_failure_is_logged(monkeypatch):
    bv, address = _commentable_view()

    def broken(*args, **kwargs):
        raise RuntimeError("no comments here")

    monkeypatch.setattr(bn_adapter, "_add_comment", broken)
    found, added = comment_constants_with_count(bv, address)
    assert found and added == 0 and any("no comments here" in text for _, text in bn.LOG_RECORDS)


def test_remove_dialog_says_what_is_kept(monkeypatch):
    asked = []
    monkeypatch.setattr(plugin, "_ask_yes_no", lambda text: asked.append(text) or False)
    assert plugin._cmd_remove(build_wdm_x64_view()) == 0
    assert "Comment IOCTL Constants Here" in asked[0] and "WDFFUNCTIONS" in asked[0]
    assert "DRIVER_TRIAGE_IOCTL" in asked[0]


# --------------------------------------------------------------------------- CLI


def _run(argv, views):
    out, err = io.StringIO(), io.StringIO()

    def opener(path):
        value = views[path]
        if isinstance(value, Exception):
            raise value
        return value

    code = cli.main(argv, opener=opener, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def test_cli_several_json_reports_are_one_array():
    code, out, err = _run(["--format", "json", "a.sys", "b.sys"], {"a.sys": build_wdm_x64_view(),
                                                                   "b.sys": build_kmdf_x64_view()})
    data = json.loads(out)
    assert code == 0 and not err and isinstance(data, list) and len(data) == 2
    assert [d["format"] for d in data] == ["driver-triage-report"] * 2
    assert TriageReport.from_dict(data[1]).driver_model == "KMDF"
    code, out, _ = _run(["--format", "json", "a.sys"], {"a.sys": build_wdm_x64_view()})
    assert isinstance(json.loads(out), dict)  # a single input prints the report itself
    code, out, err = _run(["--format", "json", "a.sys", "gone.sys"], {"a.sys": build_wdm_x64_view(),
                                                                      "gone.sys": OSError("missing")})
    assert code == cli.EXIT_ERROR and len(json.loads(out)) == 1 and "cannot open gone.sys" in err
    code, out, _ = _run(["--format", "json", "x.sys", "y.sys"], {"x.sys": OSError("a"), "y.sys": OSError("b")})
    assert json.loads(out) == []


def test_cli_json_with_output_dir_writes_files(tmp_path):
    code, out, _ = _run(["--format", "json", "--output", str(tmp_path), "a.sys", "b.sys"],
                        {"a.sys": build_wdm_x64_view(), "b.sys": build_wdm_x64_view()})
    assert code == 0 and out.count(" -> ") == 2
    assert json.loads((tmp_path / "a.sys.driver-triage.json").read_text(encoding="utf-8"))["format"]


def test_cli_max_il_nodes():
    code, out, _ = _run(["--format", "json", "--max-il-nodes", "4000", "a.sys"], {"a.sys": build_wdm_x64_view()})
    assert code == 0 and json.loads(out)["options"]["max_il_nodes"] == 4000
    code, out, _ = _run(["--format", "json", "--max-il-nodes", "10", "a.sys"], {"a.sys": build_wdm_x64_view()})
    assert json.loads(out)["options"]["max_il_nodes"] == 1000  # clamped to the setting's range
    assert "--max-il-nodes" in cli.build_parser().format_help()


# ------------------------------------------------------------------- root loader


def _load_root(name):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "__init__.py",
                                                  submodule_search_locations=[str(REPO_ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _unload(name):
    for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
        del sys.modules[key]


def _failing_register(*args, **kwargs):
    raise RuntimeError("command registry unavailable")


def test_plugin_load_failure_reaches_binary_ninjas_loader(monkeypatch):
    """A failing registration is not hidden: Binary Ninja's plugin loader reports it."""
    monkeypatch.setattr(bn.PluginCommand, "register", _failing_register)
    name = f"dt_broken_{uuid.uuid4().hex}"
    try:
        with pytest.raises(RuntimeError, match="command registry unavailable"):
            _load_root(name)
    finally:
        _unload(name)


def test_import_error_of_another_module_is_reraised(monkeypatch):
    """Only a missing ``binaryninja`` is silent; a broken import inside the plugin is re-raised."""
    name = f"dt_poisoned_{uuid.uuid4().hex}"
    monkeypatch.setitem(sys.modules, f"{name}.driver_triage.bn_adapter", None)
    try:
        with pytest.raises(ImportError) as raised:
            _load_root(name)
        assert raised.value.name == f"{name}.driver_triage.bn_adapter"
    finally:
        _unload(name)
    assert bn.PluginCommand.registered == []


@pytest.mark.parametrize("missing", ["binaryninja"])
def test_missing_binaryninja_stays_silent(monkeypatch, missing):
    monkeypatch.setitem(sys.modules, missing, None)
    name = f"dt_nobn_{uuid.uuid4().hex}"
    try:
        _load_root(name)
    finally:
        _unload(name)
    assert not [text for level, text in bn.LOG_RECORDS if level == "error"]
