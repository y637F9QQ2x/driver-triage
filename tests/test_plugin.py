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


# ------------------------------------------------------------------ settings names and migration

SETTING_KEYS = ("maxCallDepth", "maxFunctions", "maxIlNodes", "strictIoctlFilter", "createMissingFunctions",
                "waitForAnalysis", "renameHandlers", "applyPrototypes", "annotate", "highlight", "addTags",
                "applyIoctlEnum", "defineWdfTypes", "removeStaleAnnotations", "showReport")


def _saved_by_1_0(key, value, resource=None):
    """A value Driver Triage 1.0.0 saved under its old key (kept by Binary Ninja until the key is registered)."""
    bn.Settings._values[(None if resource is None else id(resource), f"driverTriage.{key}")] = value


def test_settings_use_the_package_name_and_keep_the_old_names_readable(registered):
    assert plugin.SETTINGS_GROUP == "driver_triage" and plugin.LEGACY_SETTINGS_GROUP == "driverTriage"
    assert bn.Settings._groups["driver_triage"] == "Driver Triage"
    assert bn.Settings._groups["driverTriage"] == "Driver Triage (old setting names)"
    for key in SETTING_KEYS:
        new, old = bn.Settings._schema[f"driver_triage.{key}"], bn.Settings._schema[f"driverTriage.{key}"]
        assert "readOnly" not in new and old["readOnly"] is True
        assert (old["type"], old["default"]) == (new["type"], new["default"])
        assert old["title"] == f"{new['title']} (old name)" and f"driver_triage.{key}" in old["description"]
    assert sorted(k for k in bn.Settings._schema if k.startswith("driver_triage.")) == \
        sorted(f"driver_triage.{key}" for key in SETTING_KEYS)


def test_user_values_saved_under_the_old_names_are_carried_over(monkeypatch):
    _saved_by_1_0("maxCallDepth", 4)
    _saved_by_1_0("showReport", False)
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    settings = bn.Settings()
    assert settings.get_integer("driver_triage.maxCallDepth") == 4
    assert settings.get_bool("driver_triage.showReport") is False
    assert settings.get_integer("driverTriage.maxCallDepth") == 4  # the old value is left in place
    options = plugin.read_options()
    assert options.max_call_depth == 4 and options.show_report is False
    assert options.max_functions == AnalysisOptions().max_functions  # never set: default
    assert any("carried 2 setting(s) over" in text for level, text in bn.LOG_RECORDS if level == "info")
    # idempotent: nothing is copied again, and a later change of the new key is kept
    settings.set_integer("driver_triage.maxCallDepth", 1)
    assert plugin._migrate_legacy_settings(settings) == 0
    assert plugin.read_options().max_call_depth == 1


def test_a_new_value_at_the_same_level_wins_over_the_old_one(registered):
    settings = bn.Settings()
    settings.set_integer("driver_triage.maxFunctions", 50)
    _saved_by_1_0("maxFunctions", 900)
    assert plugin._migrate_legacy_settings(settings) == 0  # the user already chose a new value
    assert plugin.read_options().max_functions == 50


def test_values_saved_for_a_database_under_the_old_names_still_apply(registered):
    bv, other = build_wdm_x64_view(), build_wdm_x64_view()
    settings = bn.Settings()
    settings.set_bool("driver_triage.annotate", True)        # user level, new name
    _saved_by_1_0("annotate", False, resource=bv)            # this database, old name: more specific
    assert plugin.read_options(bv).annotate is False
    assert plugin.read_options(other).annotate is True
    settings.set_bool("driver_triage.annotate", True, bv)    # the new name at the same level wins
    assert plugin.read_options(bv).annotate is True


def test_migration_problems_are_logged_and_do_not_block_registration(monkeypatch):
    def broken(self, key, resource=None, scope=None):
        raise RuntimeError("settings unavailable")

    _saved_by_1_0("maxCallDepth", 4)
    monkeypatch.setattr(bn.Settings, "get_integer_with_scope", broken)
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    assert plugin._REGISTERED is True and len(bn.PluginCommand.registered) == 7
    warnings = [text for level, text in bn.LOG_RECORDS if level == "warn"]
    assert any("driverTriage.maxCallDepth" in text and "settings unavailable" in text for text in warnings)
    monkeypatch.setattr(bn, "SettingsScope", None)
    assert plugin._migrate_legacy_settings(bn.Settings()) == 0  # no scope API: nothing to do


def test_read_options_without_scope_queries(registered, monkeypatch):
    monkeypatch.delattr(bn.Settings, "get_integer_with_scope")
    monkeypatch.delattr(bn.Settings, "get_bool_with_scope")
    bv = build_wdm_x64_view()
    bn.Settings().set_integer("driver_triage.maxCallDepth", 3, bv)
    assert plugin.read_options(bv).max_call_depth == 3 and plugin.read_options().max_call_depth == 2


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


def test_remove_show_and_export_run_in_background_tasks(registered, tmp_path):
    bv = build_wdm_x64_view()
    registered[plugin.COMMAND_ANALYZE].action(bv)
    bn.BackgroundTaskThread.started.clear()
    bv.reports.clear()
    task = registered[plugin.COMMAND_SHOW].action(bv)
    assert isinstance(task, plugin._ShowReportTask) and isinstance(task, bn.BackgroundTaskThread) and task.can_cancel
    assert bn.BackgroundTaskThread.started == [task] and task.report is not None and bv.reports
    bn.INTERACTION.save_names.append(str(tmp_path / "r.json"))
    assert registered[plugin.COMMAND_EXPORT].action(bv) == str(tmp_path / "r.json")
    assert isinstance(bn.BackgroundTaskThread.started[-1], plugin._ExportTask)
    bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.YesButton)
    assert registered[plugin.COMMAND_REMOVE].action(bv) > 0
    remover = bn.BackgroundTaskThread.started[-1]
    assert isinstance(remover, plugin._RemoveTask) and remover.can_cancel and remover.finished
    assert len(bn.BackgroundTaskThread.started) == 3


def test_view_is_marked_running_while_annotations_are_removed(registered, monkeypatch):
    bv = build_wdm_x64_view()
    address = WDM["DeviceControl"] + 0x20
    seen = {}

    def fake_remove(view, progress=None, cancelled=None):
        seen["analyze"] = registered[plugin.COMMAND_ANALYZE].is_valid(view)
        seen["comment"] = registered[plugin.COMMAND_COMMENT_HERE].is_valid(view, address)
        seen["remove"] = registered[plugin.COMMAND_REMOVE].is_valid(view)
        progress("removing annotations (0/3)")
        seen["cancelled"] = cancelled()
        return 3

    monkeypatch.setattr(plugin, "remove_annotations", fake_remove)
    bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.YesButton)
    assert registered[plugin.COMMAND_REMOVE].action(bv) == 3
    assert seen == {"analyze": False, "comment": False, "remove": False, "cancelled": False}
    assert bn.BackgroundTaskThread.started[-1].progress == "Driver Triage: removing annotations (0/3)"
    assert "Removed 3 Driver Triage annotation(s)." == bn.INTERACTION.messages[-1][1]
    assert plugin._view_key(bv) not in plugin._RUNNING  # released when the task ends
    assert registered[plugin.COMMAND_ANALYZE].is_valid(bv) and registered[plugin.COMMAND_COMMENT_HERE].is_valid(bv, address)


def test_remove_while_busy_cancelled_or_failing(registered, monkeypatch):
    bv = build_wdm_x64_view()
    key = plugin._view_key(bv)
    plugin._RUNNING.add(key)
    try:
        bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.YesButton)
        assert registered[plugin.COMMAND_REMOVE].action(bv) == 0 and "already running" in bn.INTERACTION.messages[-1][1]
    finally:
        plugin._RUNNING.discard(key)
    monkeypatch.setattr(plugin, "remove_annotations", lambda view, progress=None, cancelled=None: 2)
    monkeypatch.setattr(plugin._RemoveTask, "_is_cancelled", lambda self: True)
    bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.YesButton)
    assert registered[plugin.COMMAND_REMOVE].action(bv) == 2
    assert "cancelled after 2" in bn.INTERACTION.messages[-1][1] and "again" in bn.INTERACTION.messages[-1][1]

    def boom(view, progress=None, cancelled=None):
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(plugin, "remove_annotations", boom)
    bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.YesButton)
    assert registered[plugin.COMMAND_REMOVE].action(bv) == 0
    assert isinstance(bn.BackgroundTaskThread.started[-1].error, RuntimeError)
    assert "failed" in bn.INTERACTION.messages[-1][1] and key not in plugin._RUNNING


def test_comment_here_is_disabled_while_a_task_runs(registered):
    bv = build_wdm_x64_view()
    record = registered[plugin.COMMAND_COMMENT_HERE]
    address = WDM["DeviceControl"] + 0x20
    assert record.is_valid(bv, address) and not record.is_valid(None, address)
    plugin._RUNNING.add(plugin._view_key(bv))
    try:
        assert not record.is_valid(bv, address)
    finally:
        plugin._RUNNING.discard(plugin._view_key(bv))


def test_export_asks_before_replacing_the_file_with_md_appended(registered, tmp_path):
    bv = build_wdm_x64_view()
    registered[plugin.COMMAND_ANALYZE].action(bv)
    export = registered[plugin.COMMAND_EXPORT]
    existing = tmp_path / "r.md"
    existing.write_text("keep me", encoding="utf-8")
    bn.INTERACTION.save_names.append(str(tmp_path / "r"))
    bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.NoButton)
    assert export.action(bv) is None
    assert existing.read_text(encoding="utf-8") == "keep me"
    assert bn.INTERACTION.messages[-1][1] == f"{existing} already exists. Replace it?"
    bn.INTERACTION.save_names.append(str(tmp_path / "r"))
    bn.INTERACTION.message_answers.append(bn.MessageBoxButtonResult.YesButton)
    assert export.action(bv) == str(existing)
    assert existing.read_text(encoding="utf-8").startswith("# Driver Triage")
    asked = len([m for m in bn.INTERACTION.messages if "already exists" in m[1]])
    bn.INTERACTION.save_names.append(str(existing))  # the dialog already confirmed this exact name
    assert export.action(bv) == str(existing)
    assert len([m for m in bn.INTERACTION.messages if "already exists" in m[1]]) == asked
    assert plugin.export_path("a") == "a.md" and plugin.export_path("b.TXT") == "b.TXT"


def test_describe_ioctl():
    text = plugin.describe_ioctl(decode_ioctl(0x9C40E400))
    assert text.splitlines() == [
        "0x9C40E400 = CTL_CODE(0x9C40, 0x900, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)",
        "Device type: 0x9C40 VENDOR_0x9C40 (vendor-defined)",
        "Function:    0x900 (vendor-defined)",
        "Method:      METHOD_BUFFERED",
        "Access:      FILE_READ_ACCESS | FILE_WRITE_ACCESS",
    ]
