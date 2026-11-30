"""Binary Ninja registration: commands, settings and the background analysis task."""

from __future__ import annotations

import json
import threading
from typing import Any, Dict, List, Optional, Set, Tuple

import binaryninja

from .bn_adapter import (
    METADATA_KEY,
    AnalysisCancelled,
    IoctlConstant,
    comment_constants_with_count,
    decode_constants_with_confidence,
    load_stored_report,
    remove_annotations,
    run_analysis,
)
from .core.errors import ParseError
from .core.ioctl import SHARED_RANGE_NOTE, IOCTLInfo, decode_ioctl, parse_ioctl_text
from .core.options import AnalysisOptions
from .core.report import TriageReport, render_markdown, render_text
from .core.risk import level_label

__all__ = [
    "register", "read_options", "DriverTriageTask", "SETTINGS_GROUP", "COMMAND_ANALYZE", "COMMAND_SHOW",
    "COMMAND_EXPORT", "COMMAND_REMOVE", "COMMAND_DECODE", "COMMAND_DECODE_HERE", "COMMAND_COMMENT_HERE",
    "describe_ioctl", "export_text", "summary_text",
]

_REGISTERED = False

TITLE = "Driver Triage"
SETTINGS_GROUP = "driverTriage"
COMMAND_ANALYZE = "Driver Triage\\Analyze Driver"
COMMAND_SHOW = "Driver Triage\\Show Last Report"
COMMAND_EXPORT = "Driver Triage\\Export Report..."
COMMAND_REMOVE = "Driver Triage\\Remove Annotations..."
COMMAND_DECODE = "Driver Triage\\Decode IOCTL Code..."
COMMAND_DECODE_HERE = "Driver Triage\\Decode IOCTL Constants Here"
COMMAND_COMMENT_HERE = "Driver Triage\\Comment IOCTL Constants Here"

# (setting key, schema properties, AnalysisOptions field)
_SETTINGS: Tuple[Tuple[str, Dict[str, Any], str], ...] = (
    ("maxCallDepth", {
        "title": "Call depth", "type": "number", "default": 2, "minValue": 0, "maxValue": 6,
        "description": "How many levels of direct callees to follow from DriverEntry and from IOCTL handlers "
                       "(request data such as the IRP or a user buffer is tracked into those callees).",
    }, "max_call_depth"),
    ("maxFunctions", {
        "title": "Function budget", "type": "number", "default": 400, "minValue": 1, "maxValue": 20000,
        "description": "Upper bound on the number of functions analysed in each phase (dispatch recovery, "
                       "KMDF call resolution, each handler's call graph). The report notes when it is reached.",
    }, "max_functions"),
    ("maxIlNodes", {
        "title": "IL node budget per function", "type": "number", "default": 200000, "minValue": 1000,
        "maxValue": 5000000,
        "description": "IL nodes converted per function. Larger functions (for example a huge IOCTL switch) are "
                       "truncated and the report says so; raise this value to analyse them completely.",
    }, "max_il_nodes"),
    ("strictIoctlFilter", {
        "title": "Strict IOCTL filter", "type": "boolean", "default": True,
        "description": "When no comparison with IoControlCode can be followed, keep only constants with a known "
                       "or vendor device type and a plausible layout; a documented SDK/WDK code with an implausible "
                       "layout (for example 0x00010000) is kept only when IoControlCode is compared against it. "
                       "Codes proven to be compared with IoControlCode are never filtered.",
    }, "strict_ioctl_filter"),
    ("createMissingFunctions", {
        "title": "Create missing handler functions", "type": "boolean", "default": True,
        "description": "Create a function at a dispatch routine or KMDF callback address that has none, and "
                       "re-enable analysis of a handler Binary Ninja skipped because of analysis.limits.",
    }, "create_missing_functions"),
    ("waitForAnalysis", {
        "title": "Wait for auto-analysis", "type": "boolean", "default": True,
        "description": "Wait until Binary Ninja's initial analysis has finished before analysing the driver, so "
                       "no function or IL is missing.",
    }, "wait_for_analysis"),
    ("renameHandlers", {
        "title": "Rename default-named (sub_*) handlers", "type": "boolean", "default": True,
        "description": "Rename sub_* dispatch routines, KMDF callbacks and per-IOCTL handlers "
                       "(DispatchDeviceControl, EvtIoDeviceControl, Ioctl_00222003 ...). Names you set and names "
                       "from PDBs or exports are never changed; for the latter the role is added as a function "
                       "comment.",
    }, "rename_handlers"),
    ("applyPrototypes", {
        "title": "Apply handler prototypes", "type": "boolean", "default": True,
        "description": "Give recovered routines their WDK prototype (DRIVER_DISPATCH, EVT_WDF_IO_QUEUE_IO_DEVICE_"
                       "CONTROL, FAST_IO_DEVICE_CONTROL ...) when their type is still the auto-generated one.",
    }, "apply_prototypes"),
    ("annotate", {
        "title": "Add comments and symbols", "type": "boolean", "default": True,
        "description": "Comment IOCTL compare sites, dispatch assignments and KMDF calls; name WdfFunctions_01xxx.",
    }, "annotate"),
    ("highlight", {
        "title": "Highlight METHOD_NEITHER sites", "type": "boolean", "default": True,
        "description": "Highlight instructions that compare against METHOD_NEITHER IOCTL codes.",
    }, "highlight"),
    ("addTags", {
        "title": "Add tags", "type": "boolean", "default": True,
        "description": "Tag handlers and IOCTL compare sites (tag type 'Driver Triage') and risk findings "
                       "('Driver Triage Risk') so they can be browsed in the Tags sidebar.",
    }, "add_tags"),
    ("applyIoctlEnum", {
        "title": "Show IOCTL constants as names", "type": "boolean", "default": True,
        "description": "Define the enum DRIVER_TRIAGE_IOCTL and display recovered codes at their compare sites "
                       "with it (IOCTL_DISK_GET_DRIVE_GEOMETRY, IOCTL_00222003 ...).",
    }, "apply_ioctl_enum"),
    ("defineWdfTypes", {
        "title": "Define WDFFUNCTIONS type", "type": "boolean", "default": True,
        "description": "Define a WDFFUNCTIONS structure and apply a pointer to it on the WdfFunctions variable "
                       "(independent of 'Add comments and symbols').",
    }, "define_wdf_types"),
    ("removeStaleAnnotations", {
        "title": "Remove outdated annotations on re-run", "type": "boolean", "default": True,
        "description": "When the driver is analysed again, remove the comments, highlights, tags and enum displays "
                       "of the previous run that no longer apply (for example after changing the filter).",
    }, "remove_stale_annotations"),
    ("showReport", {
        "title": "Show report", "type": "boolean", "default": True,
        "description": "Open the report when an analysis finishes (otherwise a short summary is shown).",
    }, "show_report"),
)

_RUNNING: Set[Any] = set()
_RUNNING_LOCK = threading.Lock()


def _ui(name: str) -> Any:
    func = getattr(binaryninja, name, None)
    if func is None:
        func = getattr(getattr(binaryninja, "interaction", None), name, None)
    return func


def _register_settings() -> None:
    settings = binaryninja.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties, _field in _SETTINGS:
        settings.register_setting(f"{SETTINGS_GROUP}.{key}", json.dumps(properties, sort_keys=True))


def read_options(bv: Any = None) -> AnalysisOptions:
    """Current settings (resource scope of ``bv`` when given) as :class:`AnalysisOptions`."""
    settings = binaryninja.Settings()
    values: Dict[str, Any] = {}
    for key, properties, field_name in _SETTINGS:
        full_key = f"{SETTINGS_GROUP}.{key}"
        getter = settings.get_bool if properties["type"] == "boolean" else settings.get_integer
        try:
            values[field_name] = getter(full_key, bv) if bv is not None else getter(full_key)
        except Exception:
            continue
    return AnalysisOptions.from_mapping(values)


def describe_ioctl(info: IOCTLInfo, confidence: Optional[str] = None) -> str:
    vendor_device = " (vendor-defined)" if info.is_vendor_device else ""
    vendor_function = " (vendor-defined)" if info.is_vendor_function else ""
    lines = [info.summary()]
    if info.known_names:
        lines.append(f"Known as:    {', '.join(info.known_names)}")
    elif info.possible_names:
        lines.append(f"Possibly:    {', '.join(info.possible_names)} ({SHARED_RANGE_NOTE}; vendor drivers use this "
                     f"range for their own codes)")
    lines.extend([
        f"Device type: 0x{info.device_type:04X} {info.device_name}{vendor_device}",
        f"Function:    0x{info.function:03X}{vendor_function}",
        f"Method:      {info.method_name}",
        f"Access:      {info.access_name}",
    ])
    if confidence is not None:
        lines.append(f"Confidence:  {confidence} that this constant is an IOCTL code")
    return "\n".join(lines)


def summary_text(report: TriageReport) -> str:
    """One-paragraph summary shown when the report window is not opened."""
    applied = report.applied
    changes = ""
    if applied is not None:
        changes = (f" Changes: {len(applied.renamed)} renamed, {applied.comments} comment(s), "
                   f"{applied.highlights} highlight(s), {applied.tags} tag(s), {applied.prototypes} prototype(s).")
    nothing = " Nothing driver-specific was recovered." if report.nothing_recovered else ""
    return (f"{report.driver_model}: {len(report.dispatch.entries)} dispatch routine(s), "
            f"{len(report.unique_ioctls())} IOCTL code(s), {len(report.risk.findings)} finding(s); "
            f"risk {level_label(report.risk.level)}.{nothing}{changes} "
            f"Use 'Show Last Report' for details.")


def _show_message(text: str, icon: str = "InformationIcon") -> None:
    show = _ui("show_message_box")
    if callable(show):
        try:
            icons = getattr(binaryninja, "MessageBoxIcon", None)
            buttons = getattr(binaryninja, "MessageBoxButtonSet", None)
            if icons is not None and buttons is not None:
                show(TITLE, text, buttons.OKButtonSet, getattr(icons, icon))
            else:
                show(TITLE, text)
            return
        except Exception:
            pass
    binaryninja.log_info(text)


def _ask_yes_no(text: str) -> bool:
    show = _ui("show_message_box")
    buttons = getattr(binaryninja, "MessageBoxButtonSet", None)
    results = getattr(binaryninja, "MessageBoxButtonResult", None)
    if not callable(show) or buttons is None or results is None:
        return False
    try:
        answer = show(TITLE, text, buttons.YesNoButtonSet, getattr(binaryninja.MessageBoxIcon, "QuestionIcon"))
    except Exception:
        return False
    return answer == results.YesButton


def _show_report(bv: Any, report: TriageReport) -> None:
    title = f"{TITLE}: {report.view_name}" if report.view_name else TITLE
    markdown = render_markdown(report, title)
    plaintext = render_text(report, title)
    for show in (getattr(bv, "show_markdown_report", None), _ui("show_markdown_report")):
        if callable(show):
            try:
                show(title, markdown, plaintext)
                return
            except Exception:
                continue
    binaryninja.log_info(plaintext)


def _view_key(bv: Any) -> Any:
    try:
        return hash(bv)
    except Exception:
        return id(bv)


def _is_running(bv: Any) -> bool:
    with _RUNNING_LOCK:
        return _view_key(bv) in _RUNNING


class DriverTriageTask(binaryninja.BackgroundTaskThread):
    """Runs analysis off the UI thread; cancellable from the status bar."""

    def __init__(self, bv: Any, options: AnalysisOptions) -> None:
        super().__init__(f"{TITLE}: starting", True)
        self.bv = bv
        self.options = options
        self.report: Optional[TriageReport] = None
        self.error: Optional[BaseException] = None

    def _set_progress(self, message: str) -> None:
        self.progress = f"{TITLE}: {message}"

    def _is_cancelled(self) -> bool:
        try:
            return bool(self.cancelled)
        except Exception:
            return False

    def run(self) -> None:
        try:
            report, applied = run_analysis(self.bv, self.options, progress=self._set_progress,
                                           cancelled=self._is_cancelled)
            self.report = report
            binaryninja.log_info(
                f"[{TITLE}] {report.driver_model}: {len(report.dispatch.entries)} dispatch routine(s), "
                f"{len(report.unique_ioctls())} IOCTL code(s), risk {report.risk.level} "
                f"({report.risk.score}/100); {len(applied.renamed)} renamed, {applied.comments} comment(s)"
            )
            if self.options.show_report:
                _show_report(self.bv, report)
            else:
                _show_message(summary_text(report))
        except AnalysisCancelled:
            binaryninja.log_warn(f"[{TITLE}] analysis cancelled")
            _show_message("The Driver Triage analysis was cancelled; no annotations were applied.")
        except Exception as exc:  # report, never crash the UI thread pool
            self.error = exc
            binaryninja.log_error(f"[{TITLE}] analysis failed: {exc!r}")
            _show_message(f"The Driver Triage analysis failed: {exc!r}\n\nSee the Log pane for details.",
                          "ErrorIcon")
        finally:
            with _RUNNING_LOCK:
                _RUNNING.discard(_view_key(self.bv))


def _can_analyze(bv: Any) -> bool:
    return bv is not None and not _is_running(bv)


def _has_report(bv: Any) -> bool:
    if bv is None:
        return False
    try:
        bv.query_metadata(METADATA_KEY)
        return True
    except Exception:
        return False


def _cmd_analyze(bv: Any) -> Optional[DriverTriageTask]:
    key = _view_key(bv)
    with _RUNNING_LOCK:
        if key in _RUNNING:
            busy = True
        else:
            busy = False
            _RUNNING.add(key)
    if busy:
        _show_message("A Driver Triage analysis of this view is already running; wait for it to finish or cancel "
                      "it from the status bar.")
        return None
    task = DriverTriageTask(bv, read_options(bv))
    try:
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


def _cmd_show_report(bv: Any) -> None:
    report = load_stored_report(bv)
    if report is None:
        _show_message("No stored Driver Triage report for this view; run 'Plugins > Driver Triage > Analyze Driver' "
                      "first.")
        return
    _show_report(bv, report)


def export_text(report: TriageReport, path: str) -> Tuple[str, str]:
    """``(path, content)`` for an export: JSON for ``.json``, plain text for ``.txt``,
    Markdown otherwise (``.md`` is appended when the name has no known extension)."""
    lowered = path.lower()
    title = f"{TITLE}: {report.view_name}" if report.view_name else TITLE
    if lowered.endswith(".json"):
        return path, report.to_json(indent=2) + "\n"
    if lowered.endswith(".txt"):
        return path, render_text(report, title)
    if not (lowered.endswith(".md") or lowered.endswith(".markdown")):
        path += ".md"
    return path, render_markdown(report, title)


def _cmd_export(bv: Any) -> Optional[str]:
    report = load_stored_report(bv)
    if report is None:
        _show_message("No stored Driver Triage report for this view; run 'Analyze Driver' first.")
        return None
    prompt = _ui("get_save_filename_input")
    if not callable(prompt):
        _show_message("This Binary Ninja build cannot show a save dialog.")
        return None
    stem = (report.view_name or "driver").rsplit(".", 1)[0] or "driver"
    chosen = prompt("Export Driver Triage report", "Markdown (*.md);;JSON (*.json);;Text (*.txt)",
                    f"{stem}.driver-triage.md")
    if isinstance(chosen, (bytes, bytearray)):
        chosen = bytes(chosen).decode("utf-8", "replace")
    if not chosen or not isinstance(chosen, str):
        return None
    path, content = export_text(report, chosen)
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    except OSError as exc:
        _show_message(f"Could not write {path}: {exc}", "ErrorIcon")
        return None
    binaryninja.log_info(f"[{TITLE}] report exported to {path}")
    _show_message(f"Report exported to {path}")
    return path


def _cmd_remove(bv: Any) -> int:
    if not _ask_yes_no("Remove every comment line (including those added by 'Comment IOCTL Constants Here'), "
                       "highlight, tag and IOCTL enum display added by Driver Triage, and restore the default sub_* "
                       "names of functions it renamed (unless you renamed them since)? Applied prototypes, the "
                       "DRIVER_TRIAGE_IOCTL and WDFFUNCTIONS types and the WdfFunctions_01xxx symbol are kept. This "
                       "is one undo step."):
        return 0
    removed = remove_annotations(bv)
    _show_message(f"Removed {removed} Driver Triage annotation(s)." if removed else
                  "No Driver Triage annotations were found in this database.")
    return removed


def _cmd_decode_prompt(bv: Any) -> Optional[IOCTLInfo]:
    prompt = _ui("get_text_line_input")
    if not callable(prompt):
        return None
    text = prompt("IOCTL code (0x222003, 222003h, decimal 2236419 or CTL_CODE(...)):", TITLE)
    if text is None:
        return None
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "replace")
    try:
        info = decode_ioctl(parse_ioctl_text(text))
    except ParseError as exc:
        _show_message(f"Cannot decode {str(text)[:80]!r}: {exc}")
        return None
    message = describe_ioctl(info, None)
    binaryninja.log_info(f"[{TITLE}] {info.label()}")
    _show_message(message)
    return info


def _describe_constants(found: List[IoctlConstant]) -> str:
    return "\n\n".join(describe_ioctl(c.info, c.confidence) for c in found)


def _cmd_decode_here(bv: Any, address: int) -> List[IOCTLInfo]:
    found = decode_constants_with_confidence(bv, address)
    if not found:
        _show_message(f"No IOCTL-like constant in the instruction at 0x{address:x}.")
        return []
    for constant in found:
        binaryninja.log_info(f"[{TITLE}] 0x{address:x}: {constant.info.label()} [{constant.confidence}]")
    _show_message(_describe_constants(found) + "\n\nUse 'Comment IOCTL Constants Here' to keep this as a comment.")
    return [c.info for c in found]


def _cmd_comment_here(bv: Any, address: int) -> List[IOCTLInfo]:
    found, added = comment_constants_with_count(bv, address)
    if not found:
        _show_message(f"No IOCTL-like constant in the instruction at 0x{address:x}.")
        return []
    for constant in found:
        binaryninja.log_info(f"[{TITLE}] commented 0x{address:x}: {constant.info.label()} [{constant.confidence}]")
    if added:
        head = f"Added {added} IOCTL comment line(s) at 0x{address:x}"
    else:
        head = f"The IOCTL comment at 0x{address:x} was already present; nothing was added"
    _show_message(f"{head} ('Remove Annotations...' removes them):\n\n{_describe_constants(found)}")
    return [c.info for c in found]


def register() -> None:
    """Register settings and commands once; later calls are no-ops."""
    global _REGISTERED
    if _REGISTERED:
        return
    _register_settings()
    command = binaryninja.PluginCommand
    command.register(COMMAND_ANALYZE, "Recover dispatch routines, KMDF callbacks and IOCTL codes; assess risk",
                     _cmd_analyze, _can_analyze)
    command.register(COMMAND_SHOW, "Show the report stored by the last analysis", _cmd_show_report, _has_report)
    command.register(COMMAND_EXPORT, "Save the last report as Markdown, JSON or text", _cmd_export, _has_report)
    command.register(COMMAND_REMOVE, "Remove the comments, highlights, tags and names Driver Triage added",
                     _cmd_remove, lambda bv: bv is not None and not _is_running(bv))
    command.register(COMMAND_DECODE, "Decode a CTL_CODE value", _cmd_decode_prompt, lambda bv: bv is not None)
    command.register_for_address(COMMAND_DECODE_HERE, "Decode IOCTL-looking operands of this instruction",
                                 _cmd_decode_here)
    command.register_for_address(COMMAND_COMMENT_HERE, "Decode IOCTL-looking operands and add them as a comment",
                                 _cmd_comment_here)
    _REGISTERED = True

