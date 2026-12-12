"""plugin.py: feedback, concurrency, export, annotation removal and decoding with confidence; cli.py."""

from __future__ import annotations

import io
import json
import sys

import binaryninja as bn
import pytest
from _samples import WDM, build_wdm_x64_view

from driver_triage import cli, plugin
from driver_triage.bn_adapter import ANNOTATIONS_KEY, AnalysisCancelled
from driver_triage.core.ioctl import decode_ioctl
from driver_triage.core.options import AnalysisOptions
from driver_triage.core.report import TriageReport


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._RUNNING.clear()
    plugin.register()
    yield {record.name: record for record in bn.PluginCommand.registered}
    plugin._RUNNING.clear()


def test_analysis_already_running_is_refused(registered):
    bv = build_wdm_x64_view()
    record = registered[plugin.COMMAND_ANALYZE]
    plugin._RUNNING.add(plugin._view_key(bv))
    assert not record.is_valid(bv)
    assert record.action(bv) is None
    assert "already running" in bn.INTERACTION.messages[-1][1]
    assert not registered[plugin.COMMAND_REMOVE].is_valid(bv)
    plugin._RUNNING.clear()
    assert record.is_valid(bv) and registered[plugin.COMMAND_REMOVE].is_valid(bv)
    task = record.action(bv)
    assert task.report is not None and plugin._view_key(bv) not in plugin._RUNNING


def test_start_failure_releases_the_view(registered, monkeypatch):
    bv = build_wdm_x64_view()

    def broken_start(self):
        raise RuntimeError("no threads")

    monkeypatch.setattr(plugin.DriverTriageTask, "start", broken_start)
    with pytest.raises(RuntimeError):
        registered[plugin.COMMAND_ANALYZE].action(bv)
    assert plugin._view_key(bv) not in plugin._RUNNING


def test_failure_and_cancel_are_shown_not_only_logged(registered, monkeypatch):
    bv = build_wdm_x64_view()

    def boom(*args, **kwargs):
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(plugin, "run_analysis", boom)
    registered[plugin.COMMAND_ANALYZE].action(bv)
    title, text = bn.INTERACTION.messages[-1]
    assert "failed" in text and "Log pane" in text
    assert bn.INTERACTION.message_buttons[-1][1] == bn.MessageBoxIcon.ErrorIcon

    def cancel(*args, **kwargs):
        raise AnalysisCancelled("stop")

    monkeypatch.setattr(plugin, "run_analysis", cancel)
    registered[plugin.COMMAND_ANALYZE].action(bv)
    assert "cancelled" in bn.INTERACTION.messages[-1][1]


def test_summary_when_the_report_window_is_disabled(registered):
    bv = build_wdm_x64_view()
    bn.Settings().set_bool(f"{plugin.SETTINGS_GROUP}.showReport", False)
    registered[plugin.COMMAND_ANALYZE].action(bv)
    text = bn.INTERACTION.messages[-1][1]
    assert text.startswith("WDM: 4 dispatch routine(s), 5 IOCTL code(s)") or "IOCTL code(s)" in text
    assert "Changes: 3 renamed" in text and "Show Last Report" in text
    empty = plugin.summary_text(TriageReport())
    assert "Nothing driver-specific was recovered" in empty and "Changes" not in empty


def test_export_report(registered, tmp_path):
    bv = build_wdm_x64_view()
    export = registered[plugin.COMMAND_EXPORT]
    assert not export.is_valid(bv)
    assert export.action(bv) is None and "No stored Driver Triage report" in bn.INTERACTION.messages[-1][1]
    registered[plugin.COMMAND_ANALYZE].action(bv)
    assert export.is_valid(bv)
    targets = [tmp_path / "r.json", tmp_path / "r.txt", tmp_path / "plain", tmp_path / "missing" / "r.md"]
    bn.INTERACTION.save_names.extend([str(t) for t in targets] + [None, b"" ])
    assert export.action(bv) == str(targets[0])
    assert TriageReport.from_json((tmp_path / "r.json").read_text(encoding="utf-8"))  # valid, re-importable JSON
    assert export.action(bv) == str(targets[1])
    assert (tmp_path / "r.txt").read_text(encoding="utf-8").startswith("Driver Triage: vuln.sys")
    assert export.action(bv) == str(targets[2]) + ".md"
    assert (tmp_path / "plain.md").read_text(encoding="utf-8").startswith(r"# Driver Triage: vuln\.sys")
    assert export.action(bv) is None and "Could not write" in bn.INTERACTION.messages[-1][1]
    assert export.action(bv) is None and export.action(bv) is None  # dialog cancelled
    prompt, ext, default = bn.INTERACTION.save_prompts[0]
    assert "JSON (*.json)" in ext and default == "vuln.driver-triage.md"


def test_export_without_dialog(registered, monkeypatch):
    bv = build_wdm_x64_view()
    registered[plugin.COMMAND_ANALYZE].action(bv)
    monkeypatch.delattr(bn, "get_save_filename_input")
    monkeypatch.setattr(bn.interaction, "get_save_filename_input", None)
    assert plugin._cmd_export(bv) is None and "cannot show a save dialog" in bn.INTERACTION.messages[-1][1]


def test_export_text_helper():
    report = TriageReport(view_name="x.sys")
    assert plugin.export_text(report, "a.JSON")[1].startswith("{\n")
    assert plugin.export_text(report, "a.markdown")[0] == "a.markdown"


def test_remove_annotations_command(registered):
    bv = build_wdm_x64_view()
    registered[plugin.COMMAND_ANALYZE].action(bv)
    assert bv.get_function_at(WDM["DeviceControl"]).name == "DispatchDeviceControl"
    remove = registered[plugin.COMMAND_REMOVE]
    bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.NoButton)
    assert remove.action(bv) == 0
    assert bv.get_function_at(WDM["DeviceControl"]).name == "DispatchDeviceControl"
    bn.INTERACTION.message_answers.extend([bn.MessageBoxButtonResult.YesButton])
    assert remove.action(bv) > 0
    assert "Removed" in bn.INTERACTION.messages[-1][1]
    assert bv.get_function_at(WDM["DeviceControl"]).name == "sub_140001500"
    bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.YesButton)
    assert remove.action(bv) == 0 and "No Driver Triage annotations" in bn.INTERACTION.messages[-1][1]
    assert json.loads(bv.query_metadata(ANNOTATIONS_KEY))["comments"] == []


def test_yes_no_without_ui(monkeypatch):
    monkeypatch.delattr(bn, "show_message_box")
    monkeypatch.setattr(bn.interaction, "show_message_box", None)
    assert plugin._ask_yes_no("?") is False

    def broken(*args):
        raise RuntimeError("no ui")

    monkeypatch.setattr(bn.interaction, "show_message_box", broken)
    assert plugin._ask_yes_no("?") is False


def test_decode_here_shows_confidence_and_comment_command(registered):
    bv = build_wdm_x64_view()
    address = WDM["DeviceControl"] + 0x20
    bv.arch.instruction_text[address] = ([
        bn.InstructionTextToken(bn.InstructionTextTokenType.IntegerToken, "0x70000", 0x70000)], 5)
    infos = registered[plugin.COMMAND_DECODE_HERE].action(bv, address)
    assert [i.code for i in infos] == [0x70000]
    text = bn.INTERACTION.messages[-1][1]
    assert "Known as:    IOCTL_DISK_GET_DRIVE_GEOMETRY" in text and "Confidence:  low" in text  # zero low word
    assert "Comment IOCTL Constants Here" in text
    comment = registered[plugin.COMMAND_COMMENT_HERE]
    assert [i.code for i in comment.action(bv, address)] == [0x70000]
    assert "IOCTL_DISK_GET_DRIVE_GEOMETRY" in bv.get_function_at(WDM["DeviceControl"]).get_comment_at(address)
    assert comment.action(bv, address + 1) == [] and "No IOCTL-like constant" in bn.INTERACTION.messages[-1][1]


def test_describe_ioctl_with_confidence_and_message_fallbacks(monkeypatch):
    text = plugin.describe_ioctl(decode_ioctl(0x00090073), "medium")
    assert "Known as:    FSCTL_GET_RETRIEVAL_POINTERS" in text and text.endswith("Confidence:  medium that this "
                                                                               "constant is an IOCTL code")
    monkeypatch.delattr(bn, "MessageBoxIcon")
    plugin._show_message("plain call")
    assert bn.INTERACTION.messages[-1] == ("Driver Triage", "plain call")


def test_decode_prompt_mentions_decimal(registered, monkeypatch):
    prompts = []
    monkeypatch.setattr(bn, "get_text_line_input", lambda prompt, title: prompts.append(prompt) or "2236419")
    assert registered[plugin.COMMAND_DECODE].action(None).code == 0x222003
    assert "decimal" in prompts[0]


def test_new_settings_reach_the_options(registered):
    bv = build_wdm_x64_view()
    settings = bn.Settings()
    settings.set_integer(f"{plugin.SETTINGS_GROUP}.maxIlNodes", 5000)
    settings.set_bool(f"{plugin.SETTINGS_GROUP}.addTags", False)
    settings.set_bool(f"{plugin.SETTINGS_GROUP}.createMissingFunctions", False)
    options = plugin.read_options(bv)
    assert options.max_il_nodes == 5000 and not options.add_tags and not options.create_missing_functions
    assert options.apply_prototypes and options.wait_for_analysis and options.remove_stale_annotations


# ------------------------------------------------------------------------------ cli


def _run(argv, views, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, opener=lambda path: views[path] if not isinstance(views.get(path), Exception)
                    else (_ for _ in ()).throw(views[path]), stdout=out, stderr=err, **kwargs)
    return code, out.getvalue(), err.getvalue()


def test_cli_text_json_markdown_and_output_dir(tmp_path):
    code, out, err = _run(["vuln.sys"], {"vuln.sys": build_wdm_x64_view()})
    assert code == 0 and out.startswith("Driver Triage: vuln.sys") and not err
    code, out, _ = _run(["--format", "json", "a.sys", "b.sys"], {"a.sys": build_wdm_x64_view(),
                                                                 "b.sys": build_wdm_x64_view()})
    assert code == 0 and out.count('"format": "driver-triage-report"') == 2
    views = {"vuln.sys": build_wdm_x64_view()}
    code, out, _ = _run(["--format", "md", "--output", str(tmp_path / "out"), "vuln.sys"], views)
    assert code == 0 and "vuln.sys: critical ->" in out
    assert (tmp_path / "out" / "vuln.sys.driver-triage.md").read_text(encoding="utf-8").startswith("# Driver Triage")
    assert views["vuln.sys"].get_function_at(WDM["DeviceControl"]).name == "sub_140001500"  # nothing applied


def test_cli_inputs_with_the_same_basename_get_distinct_report_files(tmp_path):
    from _samples import build_kmdf_x64_view

    out_dir = tmp_path / "out"
    views = {"a/x.sys": build_wdm_x64_view(), "b/x.sys": build_kmdf_x64_view()}
    code, out, _ = _run(["--output", str(out_dir), "a/x.sys", "b/x.sys"], views)
    first, second = out_dir / "x.sys.driver-triage.txt", out_dir / "x.sys.2.driver-triage.txt"
    assert code == 0 and out.splitlines() == [f"a/x.sys: critical -> {first}", f"b/x.sys: critical -> {second}"]
    assert first.read_text(encoding="utf-8").startswith("Driver Triage: vuln.sys")   # the WDM view
    assert second.read_text(encoding="utf-8").startswith("Driver Triage: kmdf.sys")  # not overwritten by it
    assert sorted(p.name for p in out_dir.iterdir()) == sorted([first.name, second.name])


def test_cli_options_bndb_and_threshold():
    view = build_wdm_x64_view()
    code, _, _ = _run(["--bndb", "--no-strict", "--call-depth", "9", "--fail-on", "critical", "v.sys"], {"v.sys": view})
    assert code == cli.EXIT_THRESHOLD and view.databases == ["v.sys.bndb"]
    assert view.get_function_at(WDM["DeviceControl"]).name == "DispatchDeviceControl"
    code, _, _ = _run(["--fail-on", "critical", "e.sys"], {"e.sys": bn.BinaryView()})
    assert code == cli.EXIT_OK


def test_cli_errors(tmp_path):
    code, _, err = _run(["missing.sys"], {"missing.sys": OSError("no such file")})
    assert code == cli.EXIT_ERROR and "cannot open missing.sys" in err
    code, _, err = _run(["none.sys"], {"none.sys": None})
    assert code == cli.EXIT_ERROR and "could not load" in err

    class Exploding:
        file = None

        def __getattr__(self, name):
            raise RuntimeError("view died")

    code, out, err = _run(["dead.sys"], {"dead.sys": Exploding()})
    assert code == cli.EXIT_OK and "not recognised as a kernel driver" in out  # every API failure is contained
    from driver_triage import bn_adapter

    def failing(*args, **kwargs):
        raise RuntimeError("analysis exploded")

    original = bn_adapter.run_analysis
    bn_adapter.run_analysis = failing
    try:
        code, _, err = _run(["bad.sys"], {"bad.sys": build_wdm_x64_view()})
    finally:
        bn_adapter.run_analysis = original
    assert code == cli.EXIT_ERROR and "analysis of bad.sys failed" in err
    view = build_wdm_x64_view()
    view.create_database = lambda path: False
    code, _, err = _run(["--bndb", "x.sys"], {"x.sys": view})
    assert code == cli.EXIT_ERROR and "could not save x.sys.bndb" in err
    (tmp_path / "blocked").write_text("file, not a directory")
    code, _, err = _run(["--output", str(tmp_path / "blocked"), "x.sys"], {"x.sys": build_wdm_x64_view()})
    assert code == cli.EXIT_ERROR and "cannot create the output directory" in err
    (tmp_path / "x.sys.driver-triage.txt").mkdir()  # the report file name is taken by a directory
    code, _, err = _run(["--output", str(tmp_path), "x.sys"], {"x.sys": build_wdm_x64_view()})
    assert code == cli.EXIT_ERROR and "cannot write" in err


def test_cli_uses_binaryninja_load_and_reports_missing_api(monkeypatch):
    bn.fake_register_load("reg.sys", build_wdm_x64_view())
    out = io.StringIO()
    assert cli.main(["reg.sys"], stdout=out, stderr=io.StringIO()) == 0 and "vuln.sys" in out.getvalue()
    monkeypatch.delattr(bn, "load")
    err = io.StringIO()
    assert cli.main(["reg.sys"], stdout=io.StringIO(), stderr=err) == cli.EXIT_NO_BINARYNINJA
    assert "has no load()" in err.getvalue()
    import driver_triage

    monkeypatch.delattr(driver_triage, "bn_adapter")
    monkeypatch.setitem(sys.modules, "driver_triage.bn_adapter", None)
    err = io.StringIO()
    assert cli.main(["reg.sys"], stdout=io.StringIO(), stderr=err) == cli.EXIT_NO_BINARYNINJA
    assert "not importable" in err.getvalue()


def test_cli_render_and_parser():
    report = TriageReport(view_name="z.sys")
    assert cli.render(report, "text").startswith("Driver Triage: z.sys")
    assert cli.render(TriageReport(), "md").startswith("# Driver Triage")
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([])
    assert AnalysisOptions.from_mapping({"max_call_depth": 99}).max_call_depth == 6
