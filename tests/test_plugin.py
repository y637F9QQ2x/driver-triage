"""plugin.py: settings, commands and the background task (fake binaryninja)."""

from __future__ import annotations

import binaryninja as bn
import pytest
from _samples import WDM, build_wdm_x64_view

from driver_triage import plugin
from driver_triage.bn_adapter import METADATA_KEY, AnalysisCancelled
from driver_triage.core.ioctl import decode_ioctl
from driver_triage.core.options import AnalysisOptions


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    return {record.name: record for record in bn.PluginCommand.registered}


def test_register_commands_and_settings(registered):
    assert set(registered) == {plugin.COMMAND_ANALYZE, plugin.COMMAND_SHOW, plugin.COMMAND_EXPORT,
                               plugin.COMMAND_REMOVE, plugin.COMMAND_DECODE, plugin.COMMAND_DECODE_HERE,
                               plugin.COMMAND_COMMENT_HERE}
    assert registered[plugin.COMMAND_DECODE_HERE].kind == "address"
    assert registered[plugin.COMMAND_COMMENT_HERE].kind == "address"
    assert all(r.name.startswith("Driver Triage\\") for r in registered.values())
    settings = bn.Settings()
    for key in ("maxCallDepth", "maxFunctions", "maxIlNodes", "strictIoctlFilter", "createMissingFunctions",
                "waitForAnalysis", "renameHandlers", "applyPrototypes", "annotate", "highlight", "addTags",
                "applyIoctlEnum", "defineWdfTypes", "removeStaleAnnotations", "showReport"):
        assert settings.contains(f"{plugin.SETTINGS_GROUP}.{key}")
    assert bn.Settings._groups[plugin.SETTINGS_GROUP] == "Driver Triage"
    assert plugin.read_options() == AnalysisOptions()
    plugin.register()  # no-op
    assert len(bn.PluginCommand.registered) == 7


def test_read_options_resource_scope(registered):
    bv = build_wdm_x64_view()
    settings = bn.Settings()
    settings.set_bool(f"{plugin.SETTINGS_GROUP}.annotate", False, bv)
    settings.set_integer(f"{plugin.SETTINGS_GROUP}.maxCallDepth", 99)
    assert plugin.read_options(bv).annotate is False
    assert plugin.read_options().annotate is True
    assert plugin.read_options(bv).max_call_depth == 6  # clamped


def test_read_options_without_schema_uses_defaults():
    assert plugin.read_options() == AnalysisOptions()  # Settings empty: getters raise, defaults kept


def test_analyze_command_runs_task_and_shows_report(registered):
    bv = build_wdm_x64_view()
    record = registered[plugin.COMMAND_ANALYZE]
    assert record.is_valid(bv) and not record.is_valid(None)
    task = record.action(bv)
    assert task.finished and task.error is None
    assert task.report is not None and task.report.driver_model == "WDM"
    assert bn.BackgroundTaskThread.started == [task]
    assert task.progress.startswith("Driver Triage:")
    title, markdown, plaintext = bv.reports[-1]
    assert title == "Driver Triage: vuln.sys"
    assert "## IOCTL codes" in markdown and "IOCTL codes: 4" in plaintext
    assert isinstance(bv.query_metadata(METADATA_KEY), str)
    assert any("WDM: 4 dispatch routine(s), 4 IOCTL code(s), risk critical" in text for _, text in bn.LOG_RECORDS)
    assert bv.get_function_at(WDM["DeviceControl"]).name == "DispatchDeviceControl"


def test_analyze_command_respects_show_report_setting(registered):
    bv = build_wdm_x64_view()
    bn.Settings().set_bool(f"{plugin.SETTINGS_GROUP}.showReport", False)
    registered[plugin.COMMAND_ANALYZE].action(bv)
    assert bv.reports == []


def test_task_failure_and_cancellation_are_logged(registered, monkeypatch):
    bv = build_wdm_x64_view()

    def boom(*args, **kwargs):
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(plugin, "run_analysis", boom)
    task = registered[plugin.COMMAND_ANALYZE].action(bv)
    assert isinstance(task.error, RuntimeError) and task.finished
    assert any(level == "error" and "synthetic failure" in text for level, text in bn.LOG_RECORDS)

    def cancelled(*args, **kwargs):
        raise AnalysisCancelled("stop")

    monkeypatch.setattr(plugin, "run_analysis", cancelled)
    task = registered[plugin.COMMAND_ANALYZE].action(bv)
    assert task.error is None
    assert any(level == "warn" and "cancelled" in text for level, text in bn.LOG_RECORDS)


def test_task_cancel_flag_is_forwarded(monkeypatch):
    seen = {}

    def fake_run(bv, options, progress, cancelled):
        progress("working")
        seen["cancelled"] = cancelled()
        raise AnalysisCancelled("x")

    monkeypatch.setattr(plugin, "run_analysis", fake_run)
    task = plugin.DriverTriageTask(build_wdm_x64_view(), AnalysisOptions())
    task.cancel()
    task.run()
    assert seen["cancelled"] is True and task.progress == "Driver Triage: working"


def test_show_report_command(registered):
    bv = build_wdm_x64_view()
    record = registered[plugin.COMMAND_SHOW]
    assert not record.is_valid(bv) and not record.is_valid(None)
    record.action(bv)
    assert "No stored Driver Triage report" in bn.INTERACTION.messages[-1][1]
    registered[plugin.COMMAND_ANALYZE].action(bv)
    bv.reports.clear()
    assert record.is_valid(bv)
    record.action(bv)
    assert bv.reports and bv.reports[0][0] == "Driver Triage: vuln.sys"


def test_decode_prompt_command(registered):
    record = registered[plugin.COMMAND_DECODE]
    bn.INTERACTION.text_inputs.extend(["0x222003", b"CTL_CODE(0x9C40, 0x900, METHOD_BUFFERED, 3)", "zzz", None])
    info = record.action(build_wdm_x64_view())
    assert info == decode_ioctl(0x222003)
    assert bn.INTERACTION.messages[-1][1].splitlines()[0] == \
        "0x00222003 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)"
    assert record.action(None).code == 0x9C40E400
    assert "vendor-defined" in bn.INTERACTION.messages[-1][1]
    assert record.action(None) is None
    assert bn.INTERACTION.messages[-1][1].startswith("Cannot decode 'zzz'")
    assert record.action(None) is None  # user cancelled the prompt


def test_decode_here_command(registered):
    bv = build_wdm_x64_view()
    address = WDM["DeviceControl"] + 0x20
    bv.arch.instruction_text[address] = ([
        bn.InstructionTextToken(bn.InstructionTextTokenType.IntegerToken, "0x222003", 0x222003)], 5)
    record = registered[plugin.COMMAND_DECODE_HERE]
    infos = record.action(bv, address)
    assert [i.code for i in infos] == [0x222003]
    assert "METHOD_NEITHER" in bn.INTERACTION.messages[-1][1]
    assert record.action(bv, address + 1) == []
    assert "No IOCTL-like constant" in bn.INTERACTION.messages[-1][1]


def test_ui_fallbacks(monkeypatch):
    monkeypatch.delattr(bn, "show_message_box")
    plugin._show_message("via interaction module")
    assert bn.INTERACTION.messages[-1] == ("Driver Triage", "via interaction module")
    monkeypatch.setattr(bn.interaction, "show_message_box", None)
    plugin._show_message("to the log")
    assert ("info", "to the log") in bn.LOG_RECORDS

    class Plain:
        pass

    report = plugin.TriageReport()
    plugin._show_report(Plain(), report)
    assert bn.INTERACTION.reports[-1][0] == "Driver Triage"

    def fail(*args):
        raise RuntimeError("no UI")

    monkeypatch.setattr(bn, "show_markdown_report", fail)
    plugin._show_report(Plain(), report)
    assert any(text.startswith("Driver Triage\n") for _, text in bn.LOG_RECORDS)


def test_decode_prompt_without_interaction(monkeypatch):
    monkeypatch.delattr(bn, "get_text_line_input")
    monkeypatch.setattr(bn.interaction, "get_text_line_input", None)
    assert plugin._cmd_decode_prompt(None) is None


def test_describe_ioctl():
    text = plugin.describe_ioctl(decode_ioctl(0x9C40E400))
    assert text.splitlines() == [
        "0x9C40E400 = CTL_CODE(0x9C40, 0x900, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)",
        "Device type: 0x9C40 VENDOR_0x9C40 (vendor-defined)",
        "Function:    0x900 (vendor-defined)",
        "Method:      METHOD_BUFFERED",
        "Access:      FILE_READ_ACCESS | FILE_WRITE_ACCESS",
    ]
