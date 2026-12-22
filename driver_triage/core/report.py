"""Triage report model, strict JSON round-tripping and Markdown/text rendering."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .dispatch import MAJOR_FUNCTION_TABLE, DispatchEntry, DispatchTable, DriverObjectStore
from .errors import ParseError
from .exposure import DeviceExposure
from .flow import IOCTL_CONTEXTS, BranchFacts, HandlerFacts
from .ioctl import CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM, SHARED_RANGE_NOTE, IOCTLInfo, decode_ioctl
from .risk import FRAMEWORKS, LEVEL_NONE, LEVEL_NOT_ASSESSED, SEVERITY_ORDER, HandlerInfo, RiskFinding, RiskReport, level_label
from .wdf import WdfBindInfo, WdfVersion

__all__ = [
    "REPORT_FORMAT", "REPORT_VERSION", "SUPPORTED_VERSIONS", "MAX_REPORT_JSON", "MAX_JSON_DEPTH", "MAX_ITEMS",
    "MAX_NOTES", "IoctlSite",
    "WdfCallSite", "CallbackEntry", "AppliedChanges", "TriageReport", "render_markdown", "render_text",
    "DRIVER_MODELS", "IOCTL_CONTEXTS", "sites_from_candidates", "merge_notes", "CONTEXT_LABELS", "fit_report",
]

REPORT_FORMAT = "driver-triage-report"
REPORT_VERSION = 2
SUPPORTED_VERSIONS = (1, 2)
MAX_REPORT_JSON = 8 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_ITEMS = 100_000
#: Most notes a stored report may hold (see :func:`merge_notes`).
MAX_NOTES = 256
_MAX_TEXT = 4096
_U64 = (1 << 64) - 1

DRIVER_MODELS = ("WDM", "KMDF", "unknown")
_CONFIDENCES = (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, CONFIDENCE_LOW)
_EXPOSURE_LEVELS = ("world", "restricted", "unknown", "none")
_IOCTL_MODES = ("", "dataflow", "heuristic")
#: How a site was seen, for the report tables.
CONTEXT_LABELS = {"cmp": "compare", "case": "switch case", "sub": "switch base", "range": "range compare",
                  "function": "function number", "table": "dispatch table"}


@dataclass(frozen=True)
class IoctlSite:
    code: int
    address: int
    function: int
    context: str
    confidence: str
    #: IRP major of the handler whose call graph compares the code (``None``: unknown)
    major: Optional[int] = None
    #: ``True`` when the value is provably compared against ``IoControlCode``
    derived: bool = False
    #: first address of the branch handling the code, and its first direct callee
    handler: Optional[int] = None
    callee: Optional[int] = None
    branch: Optional[BranchFacts] = None
    function_name: str = ""

    @property
    def info(self) -> IOCTLInfo:
        return decode_ioctl(self.code)


@dataclass(frozen=True)
class WdfCallSite:
    address: int
    index: int
    name: str
    function: int


@dataclass(frozen=True)
class CallbackEntry:
    name: str
    target: int
    source: str
    call_address: int
    major: Optional[int] = None


@dataclass(frozen=True)
class AppliedChanges:
    """What an analysis run changed in the database."""

    renamed: Tuple[Tuple[int, str, str], ...] = ()  # (address, old name, new name)
    comments: int = 0
    highlights: int = 0
    tags: int = 0
    symbols: int = 0
    types_defined: bool = False
    prototypes: int = 0
    enum_displays: int = 0
    removed: int = 0  # stale annotations of an earlier run that were removed
    functions_created: Tuple[int, ...] = ()
    errors: Tuple[str, ...] = ()


@dataclass(frozen=True)
class TriageReport:
    driver_model: str = "unknown"
    pointer_size: int = 8
    image_base: int = 0
    view_name: str = ""
    entry_points: Tuple[int, ...] = ()
    dispatch: DispatchTable = field(default=DispatchTable(8))
    wdf: Optional[WdfBindInfo] = None
    wdf_bind_info_address: Optional[int] = None
    callbacks: Tuple[CallbackEntry, ...] = ()
    wdf_calls: Tuple[WdfCallSite, ...] = ()
    ioctls: Tuple[IoctlSite, ...] = ()
    handlers: Tuple[HandlerInfo, ...] = ()
    risk: RiskReport = field(default=RiskReport((), 0, LEVEL_NONE))
    notes: Tuple[str, ...] = ()
    exposure: Optional[DeviceExposure] = None
    #: ``"dataflow"`` when codes were matched to IoControlCode, ``"heuristic"`` otherwise
    ioctl_mode: str = ""
    options: Tuple[Tuple[str, Any], ...] = ()
    applied: Optional[AppliedChanges] = None
    subsystem: str = ""

    # ------------------------------------------------------------------ helpers
    def unique_ioctls(self) -> List[IOCTLInfo]:
        return [decode_ioctl(code) for code in sorted({site.code for site in self.ioctls})]

    def callback(self, name: str) -> Optional[int]:
        for entry in self.callbacks:
            if entry.name == name:
                return entry.target
        return None

    @property
    def nothing_recovered(self) -> bool:
        """``True`` when no dispatch routine, IOCTL code or KMDF binding was found."""
        return self.dispatch.is_empty and not self.ioctls and self.wdf is None and not self.callbacks

    # ------------------------------------------------------------ serialisation
    def _cut_notes(self) -> List[str]:
        """Notes for the data :meth:`to_dict` cuts to the limits :meth:`from_dict` accepts."""
        notes: List[str] = []
        overwritten = len(self.dispatch.overwritten)
        if overwritten > _MAX_OVERWRITTEN:
            notes.append(f"{overwritten} overwritten DRIVER_OBJECT stores were found; the stored report keeps only "
                         f"the first {_MAX_OVERWRITTEN}.")
        for handler in self.handlers:
            facts = handler.facts
            if facts is None:
                continue
            groups = [("referenced names", facts.referenced_names)]
            groups.extend((name.replace("_", " "), getattr(facts, name)) for name in _FACT_SETS_V2)
            for label, names in groups:
                unique = len({name[:_MAX_FACT_NAME] for name in names})
                if unique > _MAX_FACT_ITEMS:
                    notes.append(f"Handler at 0x{handler.address:x}: at least {unique} {label}; the stored report "
                                 f"keeps only {_MAX_FACT_ITEMS}.")
                long_names = sum(1 for name in names if len(name) > _MAX_FACT_NAME)
                if long_names:
                    notes.append(f"Handler at 0x{handler.address:x}: {long_names} {label} longer than "
                                 f"{_MAX_FACT_NAME} characters are cut to that length in the stored report.")
            if len(facts.probe_sites) > _MAX_FACT_ITEMS:
                notes.append(f"Handler at 0x{handler.address:x}: {len(facts.probe_sites)} probe sites; the stored "
                             f"report keeps only the first {_MAX_FACT_ITEMS}.")
        long_texts = sum(1 for f in self.risk.findings if len(f.title) > _MAX_TEXT or len(f.detail) > _MAX_TEXT)
        if long_texts:
            notes.append(f"{long_texts} risk finding(s) have a title or detail longer than {_MAX_TEXT} characters; "
                         f"the stored report cuts them to that length.")
        if self.exposure is not None and self.exposure.interfaces > _MAX_INTERFACES:
            notes.append(f"{self.exposure.interfaces} device interface registrations were counted; the stored report "
                         f"records {_MAX_INTERFACES}.")
        return notes

    def to_dict(self) -> Dict[str, Any]:
        cut = self._cut_notes()
        return {
            "format": REPORT_FORMAT,
            "version": REPORT_VERSION,
            "driver_model": self.driver_model,
            "pointer_size": self.pointer_size,
            "image_base": self.image_base,
            "view_name": self.view_name,
            "entry_points": list(self.entry_points),
            "dispatch": {
                "entries": [
                    {"major": e.major, "handler": e.handler, "store_address": e.store_address, "via_fill": e.via_fill}
                    for e in self.dispatch.entries
                ],
                "unload": self.dispatch.unload,
                "start_io": self.dispatch.start_io,
                "add_device": self.dispatch.add_device,
                "fast_io_dispatch": self.dispatch.fast_io_dispatch,
                "fast_io_device_control": self.dispatch.fast_io_device_control,
                "overwritten": [
                    {"offset": s.offset, "value": s.value, "address": s.address, "via_extension": s.via_extension,
                     "fill": s.fill}
                    for s in self.dispatch.overwritten[:_MAX_OVERWRITTEN]
                ],
            },
            "wdf": None if self.wdf is None else _bind_info_to_dict(self.wdf),
            "wdf_bind_info_address": self.wdf_bind_info_address,
            "callbacks": [
                {"name": c.name, "target": c.target, "source": c.source, "call_address": c.call_address,
                 "major": c.major}
                for c in self.callbacks
            ],
            "wdf_calls": [
                {"address": c.address, "index": c.index, "name": c.name, "function": c.function}
                for c in self.wdf_calls
            ],
            "ioctls": [_site_to_dict(s) for s in self.ioctls],
            "handlers": [_handler_to_dict(h) for h in self.handlers],
            "risk": {
                "findings": [
                    {"severity": f.severity, "category": f.category, "title": f.title[:_MAX_TEXT],
                     "detail": f.detail[:_MAX_TEXT],
                     "ioctl": f.ioctl, "address": f.address}
                    for f in self.risk.findings
                ],
                "score": self.risk.score,
                "level": self.risk.level,
            },
            "notes": list(merge_notes(cut, self.notes)) if cut else list(self.notes),
            "exposure": None if self.exposure is None else _exposure_to_dict(self.exposure),
            "ioctl_mode": self.ioctl_mode,
            "options": {key: value for key, value in self.options},
            "applied": None if self.applied is None else _applied_to_dict(self.applied),
            "subsystem": self.subsystem,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        if indent is None:
            return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent)

    @classmethod
    def from_dict(cls, data: Any) -> "TriageReport":
        root = _Obj(data, "report")
        if root.text("format", 64) != REPORT_FORMAT:
            raise ParseError("not a driver-triage report")
        version = root.integer("version", 1, 1_000)
        if version not in SUPPORTED_VERSIONS:
            raise ParseError("unsupported report version")
        v2 = version >= 2
        pointer_size = root.integer("pointer_size", 4, 8)
        if pointer_size not in (4, 8):
            raise ParseError("pointer_size must be 4 or 8")
        model = root.text("driver_model", 16)
        if model not in DRIVER_MODELS:
            raise ParseError(f"unknown driver model {model[:16]!r}")
        dispatch = root.obj("dispatch")
        entries = []
        for item in dispatch.objects("entries", 64):
            major = item.integer("major", 0, max(MAJOR_FUNCTION_TABLE))
            entries.append(DispatchEntry(major, MAJOR_FUNCTION_TABLE[major], item.integer("handler"),
                                         item.integer("store_address"),
                                         item.boolean("via_fill") if v2 else False))
        if len({e.major for e in entries}) != len(entries):
            raise ParseError("duplicate dispatch entries")
        overwritten: Tuple[DriverObjectStore, ...] = ()
        if v2:
            overwritten = tuple(
                DriverObjectStore(o.integer("offset", 0, 0xFFFF), o.integer("value"), o.integer("address"),
                                  o.boolean("via_extension"), o.boolean("fill"))
                for o in dispatch.objects("overwritten", 4096)
            )
        table = DispatchTable(
            pointer_size=pointer_size,
            entries=tuple(sorted(entries, key=lambda e: e.major)),
            unload=dispatch.integer("unload", optional=True),
            start_io=dispatch.integer("start_io", optional=True),
            add_device=dispatch.integer("add_device", optional=True),
            fast_io_dispatch=dispatch.integer("fast_io_dispatch", optional=True),
            overwritten=overwritten,
            fast_io_device_control=dispatch.integer("fast_io_device_control", optional=True) if v2 else None,
        )
        wdf = None if root.is_null("wdf") else _bind_info_from(root.obj("wdf"))
        callbacks = tuple(
            CallbackEntry(c.text("name", 128), c.integer("target"), c.text("source", 128), c.integer("call_address"),
                          c.integer("major", 0, max(MAJOR_FUNCTION_TABLE), optional=True) if v2 else None)
            for c in root.objects("callbacks", MAX_ITEMS)
        )
        wdf_calls = tuple(
            WdfCallSite(c.integer("address"), c.integer("index", 0, 0xFFFF), c.text("name", 128), c.integer("function"))
            for c in root.objects("wdf_calls", MAX_ITEMS)
        )
        ioctls = tuple(_site_from(s, v2) for s in root.objects("ioctls", MAX_ITEMS))
        handlers = tuple(_handler_from(h, v2) for h in root.objects("handlers", 256))
        risk_obj = root.obj("risk")
        findings = []
        for f in risk_obj.objects("findings", MAX_ITEMS):
            severity = f.text("severity", 16)
            if severity not in SEVERITY_ORDER:
                raise ParseError(f"invalid severity {severity[:16]!r}")
            findings.append(RiskFinding(
                severity, f.text("category", 64), f.text("title", _MAX_TEXT), f.text("detail", _MAX_TEXT),
                f.integer("ioctl", 0, 0xFFFFFFFF, optional=True), f.integer("address", optional=True),
            ))
        level = risk_obj.text("level", 16)
        if level not in SEVERITY_ORDER + (LEVEL_NONE, LEVEL_NOT_ASSESSED):
            raise ParseError(f"invalid risk level {level[:16]!r}")
        risk = RiskReport(tuple(findings), risk_obj.integer("score", 0, 100), level)
        exposure = None
        mode = ""
        options: Tuple[Tuple[str, Any], ...] = ()
        applied = None
        subsystem = ""
        if v2:
            exposure = None if root.is_null("exposure") else _exposure_from(root.obj("exposure"))
            mode = root.text("ioctl_mode", 16)
            if mode not in _IOCTL_MODES:
                raise ParseError("invalid ioctl_mode")
            options = _options_from(root.obj("options"))
            applied = None if root.is_null("applied") else _applied_from(root.obj("applied"))
            subsystem = root.text("subsystem", 32)
        return cls(
            driver_model=model,
            pointer_size=pointer_size,
            image_base=root.integer("image_base"),
            view_name=root.text("view_name", _MAX_TEXT),
            entry_points=tuple(root.integers("entry_points", 64)),
            dispatch=table,
            wdf=wdf,
            wdf_bind_info_address=root.integer("wdf_bind_info_address", optional=True),
            callbacks=callbacks,
            wdf_calls=wdf_calls,
            ioctls=ioctls,
            handlers=handlers,
            risk=risk,
            notes=tuple(root.texts("notes", MAX_NOTES, _MAX_TEXT)),
            exposure=exposure,
            ioctl_mode=mode,
            options=options,
            applied=applied,
            subsystem=subsystem,
        )

    @classmethod
    def from_json(cls, text: Any) -> "TriageReport":
        """Parse a report produced by :meth:`to_json`; raises :class:`ParseError` on bad input."""
        if isinstance(text, (bytes, bytearray)):
            if len(text) > MAX_REPORT_JSON:
                raise ParseError("report too large")
            try:
                text = bytes(text).decode("utf-8")
            except UnicodeDecodeError:
                raise ParseError("report is not valid UTF-8") from None
        if not isinstance(text, str):
            raise ParseError(f"expected JSON text, got {type(text).__name__}")
        if len(text) > MAX_REPORT_JSON:
            raise ParseError("report too large")
        _check_json_depth(text, MAX_JSON_DEPTH)
        try:
            data = json.loads(text, parse_constant=_reject_constant)
        except ParseError:
            raise
        except (ValueError, RecursionError, TypeError, OverflowError) as exc:
            raise ParseError(f"invalid JSON: {exc.__class__.__name__}") from None
        return cls.from_dict(data)


# ------------------------------------------------------------------ JSON helpers

# The depth pre-scan finds the next quote or bracket with a plain character-class search and then
# consumes a string body with a match bounded to _MAX_JSON_STRING characters, so no single C-level
# regex call walks an unbounded token (one 8 MiB string used to hold the GIL for seconds). Every string
# of a valid report is far shorter: texts are capped at _MAX_TEXT code points and ``json.dumps`` escapes
# a code point to at most 12 characters. An unterminated string still ends the scan (``json.loads``
# rejects it); a longer string is rejected here.
_MAX_JSON_STRING = 16 * _MAX_TEXT
_JSON_SPECIAL_RE = re.compile(r'["\[\]{}]')
_JSON_STRING_BODY_RE = re.compile(r'(?:[^"\\]|\\.){0,%d}' % _MAX_JSON_STRING, re.S)


def _check_json_depth(text: str, limit: int) -> None:
    depth = 0
    pos = 0
    size = len(text)
    while True:
        match = _JSON_SPECIAL_RE.search(text, pos)
        if match is None:
            return
        token = match.group()
        pos = match.end()
        if token == '"':
            end = _JSON_STRING_BODY_RE.match(text, pos).end()
            if end >= size or (end == size - 1 and text[end] == "\\"):
                return  # unterminated string: json.loads rejects the text
            if text[end] != '"':
                raise ParseError("JSON string too long")
            pos = end + 1
        elif token in ("[", "{"):
            depth += 1
            if depth > limit:
                raise ParseError("JSON nested too deeply")
        else:
            depth = max(0, depth - 1)


def _reject_constant(name: str) -> Any:
    raise ParseError(f"non-standard JSON constant {name}")


class _Obj:
    """Strict accessor over a decoded JSON object."""

    __slots__ = ("_data", "_path")

    def __init__(self, data: Any, path: str) -> None:
        if not isinstance(data, dict):
            raise ParseError(f"{path}: expected object")
        self._data = data
        self._path = path

    def _get(self, key: str) -> Any:
        if key not in self._data:
            raise ParseError(f"{self._path}.{key}: missing")
        return self._data[key]

    def is_null(self, key: str) -> bool:
        return self._get(key) is None

    def integer(self, key: str, minimum: int = 0, maximum: int = _U64, optional: bool = False) -> Any:
        value = self._get(key)
        if value is None and optional:
            return None
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise ParseError(f"{self._path}.{key}: expected integer in [{minimum}, {maximum}]")
        return value

    def text(self, key: str, max_length: int) -> str:
        value = self._get(key)
        if not isinstance(value, str) or len(value) > max_length:
            raise ParseError(f"{self._path}.{key}: expected string of at most {max_length} characters")
        return value

    def obj(self, key: str) -> "_Obj":
        return _Obj(self._get(key), f"{self._path}.{key}")

    def _list(self, key: str, max_items: int) -> list:
        value = self._get(key)
        if not isinstance(value, list) or len(value) > max_items:
            raise ParseError(f"{self._path}.{key}: expected list of at most {max_items} items")
        return value

    def objects(self, key: str, max_items: int) -> List["_Obj"]:
        return [_Obj(item, f"{self._path}.{key}[{i}]") for i, item in enumerate(self._list(key, max_items))]

    def integers(self, key: str, max_items: int, maximum: int = _U64) -> List[int]:
        values = self._list(key, max_items)
        for value in values:
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
                raise ParseError(f"{self._path}.{key}: expected unsigned integers")
        return list(values)

    def texts(self, key: str, max_items: int, max_length: int) -> List[str]:
        values = self._list(key, max_items)
        for value in values:
            if not isinstance(value, str) or len(value) > max_length:
                raise ParseError(f"{self._path}.{key}: expected strings")
        return list(values)

    def boolean(self, key: str) -> bool:
        value = self._get(key)
        if not isinstance(value, bool):
            raise ParseError(f"{self._path}.{key}: expected boolean")
        return value

    booleans = boolean  # backwards-compatible name

    def items(self) -> List[Tuple[str, Any]]:
        return list(self._data.items())


def _bind_info_to_dict(info: WdfBindInfo) -> Dict[str, Any]:
    return {
        "version": [info.version.major, info.version.minor, info.version.build],
        "func_count": info.func_count,
        "func_table_rva": info.func_table_rva,
        "size": info.size,
        "pointer_size": info.pointer_size,
        "component_va": info.component_va,
        "func_table_va": info.func_table_va,
        "module_va": info.module_va,
        "extended": None if not info.is_extended else [
            info.min_version_required_va, info.client_version_higher_va, info.function_count_va,
            info.structure_count_va, info.structures_va,
        ],
        "offset": info.offset,
    }


def _bind_info_from(obj: _Obj) -> WdfBindInfo:
    version = obj._list("version", 3)
    if len(version) != 3 or any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 0xFFFFFFFF
                                for v in version):
        raise ParseError("wdf.version must be [major, minor, build]")
    pointer_size = obj.integer("pointer_size", 4, 8)
    if pointer_size not in (4, 8):
        raise ParseError("wdf.pointer_size must be 4 or 8")
    extended: List[Optional[int]] = [None] * 5
    if not obj.is_null("extended"):
        values = obj.integers("extended", 5)
        if len(values) != 5:
            raise ParseError("wdf.extended must contain five pointers")
        extended = list(values)
    return WdfBindInfo(
        version=WdfVersion(*version),
        func_count=obj.integer("func_count", 0, 0xFFFFFFFF),
        func_table_rva=obj.integer("func_table_rva", 0, 0xFFFFFFFF, optional=True),
        size=obj.integer("size", 0, 0xFFFFFFFF),
        pointer_size=pointer_size,
        component_va=obj.integer("component_va"),
        func_table_va=obj.integer("func_table_va"),
        module_va=obj.integer("module_va"),
        min_version_required_va=extended[0],
        client_version_higher_va=extended[1],
        function_count_va=extended[2],
        structure_count_va=extended[3],
        structures_va=extended[4],
        offset=obj.integer("offset"),
    )


_FACT_FLAGS = ("reads_user_buffer", "reads_type3_input_buffer", "reads_system_buffer", "reads_mdl_address",
               "reads_io_control_code")
_FACT_FLAGS_V2 = ("compares_input_length", "compares_output_length", "copies_with_user_length",
                  "information_from_length", "mdl_null_checked", "checks_requestor_mode", "inline_probe",
                  "path_tracked")
_FACT_SETS_V2 = ("probed_kinds", "user_pointer_sources", "unprobed_sources", "intrinsics",
                 "zero_min_size_retrievals")


_MAX_FACT_ITEMS = 4096
_MAX_FACT_NAME = 256
_MAX_OVERWRITTEN = 4096
_MAX_INTERFACES = 10_000


def _bounded_names(names: Any) -> List[str]:
    """``names`` sorted and held to the limits :func:`_handler_from` accepts, so that every report
    the analysis produces can be read back (an over-long symbol name is cut, extra names dropped)."""
    return sorted({name[:_MAX_FACT_NAME] for name in names})[:_MAX_FACT_ITEMS]


def _handler_to_dict(handler: HandlerInfo) -> Dict[str, Any]:
    facts = None
    if handler.facts is not None:
        f = handler.facts
        facts = {flag: getattr(f, flag) for flag in _FACT_FLAGS + _FACT_FLAGS_V2}
        facts["referenced_names"] = _bounded_names(f.referenced_names)
        facts["functions_analyzed"] = f.functions_analyzed
        for name in _FACT_SETS_V2:
            facts[name] = _bounded_names(getattr(f, name))
        facts["probe_sites"] = sorted(f.probe_sites)[:_MAX_FACT_ITEMS]
    return {"major": handler.major, "address": handler.address, "name": handler.name,
            "framework": handler.framework, "facts": facts}


def _handler_from(obj: _Obj, v2: bool = True) -> HandlerInfo:
    major = obj.integer("major", 0, max(MAJOR_FUNCTION_TABLE))
    framework = obj.text("framework", 8)
    if framework not in FRAMEWORKS:
        raise ParseError("invalid handler framework")
    facts = None
    if not obj.is_null("facts"):
        f = obj.obj("facts")
        values: Dict[str, Any] = {flag: f.boolean(flag) for flag in _FACT_FLAGS}
        if v2:
            values.update({flag: f.boolean(flag) for flag in _FACT_FLAGS_V2})
            values.update({name: frozenset(f.texts(name, _MAX_FACT_ITEMS, _MAX_FACT_NAME)) for name in _FACT_SETS_V2})
            values["probe_sites"] = frozenset(f.integers("probe_sites", _MAX_FACT_ITEMS))
        facts = HandlerFacts(
            referenced_names=frozenset(f.texts("referenced_names", _MAX_FACT_ITEMS, _MAX_FACT_NAME)),
            functions_analyzed=f.integer("functions_analyzed", 0, 1_000_000),
            **values,
        )
    return HandlerInfo(major, obj.integer("address"), obj.text("name", 512), facts, framework)


def _branch_to_dict(branch: BranchFacts) -> Dict[str, Any]:
    return {"input_length_checks": list(branch.input_length_checks),
            "output_length_checks": list(branch.output_length_checks), "probes": list(branch.probes),
            "uses_system_buffer": branch.uses_system_buffer, "uses_user_pointer": branch.uses_user_pointer,
            "copies_with_user_length": branch.copies_with_user_length}


def _branch_from(obj: _Obj) -> BranchFacts:
    return BranchFacts(
        input_length_checks=tuple(obj.integers("input_length_checks", 64)),
        output_length_checks=tuple(obj.integers("output_length_checks", 64)),
        probes=tuple(obj.texts("probes", 16, 128)),
        uses_system_buffer=obj.boolean("uses_system_buffer"),
        uses_user_pointer=obj.boolean("uses_user_pointer"),
        copies_with_user_length=obj.boolean("copies_with_user_length"),
    )


def _site_to_dict(site: IoctlSite) -> Dict[str, Any]:
    return {"code": site.code, "address": site.address, "function": site.function, "context": site.context,
            "confidence": site.confidence, "major": site.major, "derived": site.derived, "handler": site.handler,
            "callee": site.callee, "branch": None if site.branch is None else _branch_to_dict(site.branch),
            "function_name": site.function_name}


def _site_from(obj: _Obj, v2: bool) -> IoctlSite:
    context = obj.text("context", 16)
    confidence = obj.text("confidence", 8)
    allowed = IOCTL_CONTEXTS if v2 else ("cmp", "case", "sub")
    if context not in allowed or confidence not in _CONFIDENCES:
        raise ParseError("invalid IOCTL site context/confidence")
    site = IoctlSite(obj.integer("code", 0, 0xFFFFFFFF), obj.integer("address"), obj.integer("function"), context,
                     confidence)
    if not v2:
        return site
    return IoctlSite(
        site.code, site.address, site.function, context, confidence,
        major=obj.integer("major", 0, max(MAJOR_FUNCTION_TABLE), optional=True),
        derived=obj.boolean("derived"),
        handler=obj.integer("handler", optional=True),
        callee=obj.integer("callee", optional=True),
        branch=None if obj.is_null("branch") else _branch_from(obj.obj("branch")),
        function_name=obj.text("function_name", 512),
    )


def _exposure_to_dict(exposure: DeviceExposure) -> Dict[str, Any]:
    return {"level": exposure.level, "devices": list(exposure.devices), "links": list(exposure.links),
            "user_paths": list(exposure.user_paths), "sddl": list(exposure.sddl),
            "interfaces": max(0, min(exposure.interfaces, _MAX_INTERFACES)),
            "missing_secure_open": list(exposure.missing_secure_open), "exclusive": exposure.exclusive,
            "default_security": exposure.default_security, "world_sddl": list(exposure.world_sddl),
            "reasons": list(exposure.reasons)}


def _exposure_from(obj: _Obj) -> DeviceExposure:
    level = obj.text("level", 16)
    if level not in _EXPOSURE_LEVELS:
        raise ParseError("invalid exposure level")
    exclusive = None if obj.is_null("exclusive") else obj.boolean("exclusive")
    return DeviceExposure(
        level=level, devices=tuple(obj.texts("devices", 64, 1024)), links=tuple(obj.texts("links", 64, 1024)),
        user_paths=tuple(obj.texts("user_paths", 64, 1024)), sddl=tuple(obj.texts("sddl", 64, _MAX_TEXT)),
        interfaces=obj.integer("interfaces", 0, 10_000),
        missing_secure_open=tuple(obj.texts("missing_secure_open", 64, 1024)), exclusive=exclusive,
        default_security=obj.boolean("default_security"), world_sddl=tuple(obj.texts("world_sddl", 64, _MAX_TEXT)),
        reasons=tuple(obj.texts("reasons", 16, 512)),
    )


def _applied_to_dict(applied: AppliedChanges) -> Dict[str, Any]:
    return {"renamed": [{"address": a, "old": o, "new": n} for a, o, n in applied.renamed],
            "comments": applied.comments, "highlights": applied.highlights, "tags": applied.tags,
            "symbols": applied.symbols, "types_defined": applied.types_defined, "prototypes": applied.prototypes,
            "enum_displays": applied.enum_displays, "removed": applied.removed,
            "functions_created": list(applied.functions_created), "errors": list(applied.errors)}


def _applied_from(obj: _Obj) -> AppliedChanges:
    renamed = tuple((r.integer("address"), r.text("old", 512), r.text("new", 512))
                    for r in obj.objects("renamed", MAX_ITEMS))
    counts = {key: obj.integer(key, 0, 10_000_000) for key in
              ("comments", "highlights", "tags", "symbols", "prototypes", "enum_displays", "removed")}
    return AppliedChanges(renamed=renamed, types_defined=obj.boolean("types_defined"),
                          functions_created=tuple(obj.integers("functions_created", 4096)),
                          errors=tuple(obj.texts("errors", 256, 1024)), **counts)


def _options_from(obj: _Obj) -> Tuple[Tuple[str, Any], ...]:
    items = obj.items()
    if len(items) > 64:
        raise ParseError("too many options")
    result = []
    for key, value in sorted(items):
        if not isinstance(key, str) or len(key) > 64:
            raise ParseError("invalid option name")
        if not (isinstance(value, bool) or (isinstance(value, int) and 0 <= value <= 10_000_000)):
            raise ParseError(f"invalid value for option {key[:64]!r}")
        result.append((key, value))
    return tuple(result)


# ------------------------------------------------------------------- rendering

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~])")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _md(text: str, limit: int = 200) -> str:
    """Escape untrusted text (symbol names) for Markdown tables/paragraphs."""
    clean = _CONTROL.sub(" ", str(text))
    if len(clean) > limit:
        clean = clean[: limit - 3] + "..."
    return _MD_SPECIAL.sub(r"\\\1", clean)


def _code(text: str, limit: int = 200) -> str:
    """Untrusted text as a Markdown code span.  Backslashes are literal inside a code
    span, so nothing is backslash-escaped; a backtick (the only character that could
    close the span) is replaced.  Used in list items only, never in table cells."""
    clean = _CONTROL.sub(" ", str(text))
    if len(clean) > limit:
        clean = clean[: limit - 3] + "..."
    clean = clean.replace("`", "'")
    return f"`{clean}`" if clean.strip() else "-"


def _plain(text: str, limit: int = 200) -> str:
    clean = _CONTROL.sub(" ", str(text))
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


def _addr(value: Optional[int]) -> str:
    return "-" if value is None else f"0x{value:x}"


def _model_line(report: TriageReport) -> str:
    if report.driver_model == "KMDF" and report.wdf is not None:
        return f"KMDF {report.wdf.version} (FuncCount {report.wdf.func_count})"
    if report.driver_model == "unknown":
        return "unknown (not recognised as a kernel driver)" if report.nothing_recovered else "unknown"
    return report.driver_model


def _risk_line(report: TriageReport) -> str:
    level = report.risk.level
    label = level_label(level)
    if level in (LEVEL_NONE, LEVEL_NOT_ASSESSED):
        return label if level == LEVEL_NOT_ASSESSED else f"NONE (score {report.risk.score}/100)"
    if level == "info":
        return f"{label} (score {report.risk.score}/100)"
    return f"{label} (worst finding severity; score {report.risk.score}/100)"


@dataclass(frozen=True)
class _Row:
    info: IOCTLInfo
    first: IoctlSite
    uses: int
    contexts: Tuple[str, ...]
    majors: Tuple[int, ...]
    function: str
    handler: Optional[int]
    callee: Optional[int]
    in_checks: Tuple[int, ...]
    out_checks: Tuple[int, ...]
    confidence: str


def _ioctl_rows(report: TriageReport) -> List[_Row]:
    grouped: Dict[int, List[IoctlSite]] = {}
    for site in sorted(report.ioctls, key=lambda s: (s.code, s.address, s.context)):
        grouped.setdefault(site.code, []).append(site)
    names = _names_by_address(report)
    rows = []
    rank = {CONFIDENCE_HIGH: 0, CONFIDENCE_MEDIUM: 1, CONFIDENCE_LOW: 2}
    for code in sorted(grouped):
        sites = grouped[code]
        first = sites[0]
        contexts = tuple(dict.fromkeys(CONTEXT_LABELS.get(s.context, s.context) for s in sites))
        majors = tuple(sorted({s.major for s in sites if s.major is not None}))
        function = next((s.function_name for s in sites if s.function_name), "") or names.get(first.function, "")
        handler = next((s.handler for s in sites if s.handler is not None), None)
        callee = next((s.callee for s in sites if s.callee is not None), None)
        ins = tuple(sorted({c for s in sites if s.branch is not None for c in s.branch.input_length_checks}))
        outs = tuple(sorted({c for s in sites if s.branch is not None for c in s.branch.output_length_checks}))
        confidence = min((s.confidence for s in sites), key=lambda c: rank.get(c, 3))
        rows.append(_Row(decode_ioctl(code), first, len(sites), contexts, majors, function, handler, callee, ins,
                         outs, confidence))
    return rows


def _names_by_address(report: TriageReport) -> Dict[int, str]:
    names = {h.address: h.name for h in report.handlers if h.name}
    for site in report.ioctls:
        if site.function_name:
            names.setdefault(site.function, site.function_name)
    return names


def _major_short(major: int) -> str:
    name = MAJOR_FUNCTION_TABLE.get(major, f"0x{major:x}")
    return name.replace("IRP_MJ_", "")


def _len_text(values: Sequence[int]) -> str:
    return ", ".join(f"0x{v:x}" for v in values[:4]) + (" ..." if len(values) > 4 else "")


def _framework_label(handler: HandlerInfo) -> str:
    return {"wdm": "WDM", "kmdf": "KMDF", "fastio": "fast I/O"}.get(handler.framework, handler.framework)


def _ioctl_name(info: IOCTLInfo) -> str:
    """SDK name for the report: a documented code's name, or a shared/vendor-range
    match marked as a possibility (empty when the code has no SDK name)."""
    if info.known_names:
        return info.known_names[0]
    if info.possible_names:
        return f"{info.possible_names[0]} ({SHARED_RANGE_NOTE})"
    return ""


def _wdf_call_counts(report: TriageReport) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for call in report.wdf_calls:
        counts[call.name] = counts.get(call.name, 0) + 1
    return counts


def _callback_label(cb: CallbackEntry) -> str:
    return cb.name if cb.major is None else f"{cb.name} ({MAJOR_FUNCTION_TABLE.get(cb.major, cb.major)})"


def _applied_summary(applied: AppliedChanges) -> str:
    return (f"{len(applied.renamed)} function(s) renamed, {applied.comments} comment(s), "
            f"{applied.highlights} highlight(s), {applied.tags} tag(s), {applied.symbols} symbol(s), "
            f"{applied.prototypes} prototype(s), {applied.enum_displays} enum display(s)"
            + (", WDFFUNCTIONS type defined" if applied.types_defined else "")
            + (f", {applied.removed} stale annotation(s) of the previous run removed" if applied.removed else ""))


def render_markdown(report: TriageReport, title: str = "Driver Triage") -> str:
    """Deterministic Markdown rendering; every binary-derived string is escaped."""
    names = _names_by_address(report)
    lines: List[str] = [f"# {_md(title)}", ""]
    if report.nothing_recovered:
        lines.append("> **Nothing driver-specific was recovered.** No dispatch routine, IOCTL code or KMDF binding "
                     "was found, so the risk is not assessed. This is not a clean result: the file may not be a "
                     "kernel driver, Binary Ninja's analysis may be incomplete, or the driver registers its "
                     "routines in a way this plugin does not follow. See the notes below.")
        lines.append("")
    if report.view_name:
        lines.append(f"**Binary:** {_md(report.view_name)}  ")
    lines.append(f"**Driver model:** {_md(_model_line(report))}  ")
    if report.subsystem:
        lines.append(f"**PE subsystem:** {_md(report.subsystem)}  ")
    lines.append(f"**Pointer size:** {report.pointer_size * 8}-bit  ")
    lines.append(f"**Risk level:** {_md(_risk_line(report))}")
    if report.options:
        rendered = ", ".join(f"{k}={str(v).lower() if isinstance(v, bool) else v}" for k, v in report.options)
        lines.append("")
        lines.append(f"_Options: {_md(rendered, 600)}_")
    lines.append("")
    if report.entry_points:
        lines.append("## Entry points")
        lines.extend(f"- `{_addr(a)}` {_md(names.get(a, ''))}".rstrip() for a in report.entry_points)
        lines.append("")
    table = report.dispatch
    if not table.is_empty:
        lines.append("## WDM dispatch routines")
        lines.append("| Major function | Handler | Assigned at |")
        lines.append("|---|---|---|")
        for entry in table.entries:
            handler = f"`{_addr(entry.handler)}`" + (f" {_md(names[entry.handler])}" if entry.handler in names else "")
            where = f"`{_addr(entry.store_address)}`" + (" (fill loop)" if entry.via_fill else "")
            lines.append(f"| {entry.name} (0x{entry.major:02x}) | {handler} | {where} |")
        for label, value in (("DriverUnload", table.unload), ("DriverStartIo", table.start_io),
                             ("AddDevice", table.add_device), ("FastIoDispatch", table.fast_io_dispatch),
                             ("FastIoDeviceControl", table.fast_io_device_control)):
            if value is not None:
                lines.append(f"| {label} | `{_addr(value)}` | |")
        if table.overwritten:
            lines.append("")
            lines.append("Overwritten assignments (a later store replaced them; possible re-registration or hooking):")
            lines.append("")
            for store in table.overwritten[:64]:
                lines.append(f"- offset 0x{store.offset:x} = `{_addr(store.value)}` at `{_addr(store.address)}`")
        lines.append("")
    if report.wdf is not None or report.callbacks or report.wdf_calls:
        lines.append("## KMDF")
        if report.wdf is not None:
            info = report.wdf
            rva = "-" if info.func_table_rva is None else f"0x{info.func_table_rva:x}"
            lines.append(
                f"- WDF_BIND_INFO at `{_addr(report.wdf_bind_info_address)}`: version {info.version}, "
                f"FuncCount {info.func_count}, Size 0x{info.size:x}"
            )
            lines.append(f"- `{info.functions_symbol_name}` at `{_addr(info.func_table_va)}` (RVA {rva})")
        if report.callbacks:
            lines.append("")
            lines.append("| Callback | Target | Registered via | Call site |")
            lines.append("|---|---|---|---|")
            for cb in sorted(report.callbacks, key=lambda c: (c.name, c.target, c.call_address)):
                lines.append(f"| {_md(_callback_label(cb))} | `{_addr(cb.target)}` | {_md(cb.source)} | "
                             f"`{_addr(cb.call_address)}` |")
        if report.wdf_calls:
            counts = _wdf_call_counts(report)
            lines.append("")
            lines.append(f"{len(report.wdf_calls)} KMDF call site(s) resolved:")
            lines.append("")
            lines.append("| KMDF function | Calls |")
            lines.append("|---|---|")
            for name in sorted(counts):
                lines.append(f"| {_md(name)} | {counts[name]} |")
        lines.append("")
    if report.handlers:
        lines.append("## Control-code handlers")
        lines.append("| Major | Handler | Framework | Functions analysed |")
        lines.append("|---|---|---|---|")
        for handler in report.handlers:
            analysed = "-" if handler.facts is None else str(handler.facts.functions_analyzed)
            lines.append(f"| {MAJOR_FUNCTION_TABLE.get(handler.major, handler.major)} | `{_addr(handler.address)}` "
                         f"{_md(handler.name)} | {_framework_label(handler)} | {analysed} |")
        lines.append("")
    exposure = report.exposure
    if exposure is not None and not exposure.is_empty:
        lines.append("## Device exposure")
        lines.append(f"- Exposure: **{_md(exposure.level)}**" + (f" ({_md('; '.join(exposure.reasons), 400)})"
                                                                  if exposure.reasons else ""))
        for label, values in (("Device names", exposure.devices), ("Symbolic links", exposure.links),
                              ("Open from user mode as", exposure.user_paths), ("SDDL", exposure.sddl),
                              ("Created without FILE_DEVICE_SECURE_OPEN", exposure.missing_secure_open)):
            if values:
                lines.append(f"- {label}: " + ", ".join(_code(v, 300) for v in values))
        if exposure.interfaces:
            lines.append(f"- Device interfaces registered: {exposure.interfaces}")
        if exposure.exclusive is not None:
            lines.append(f"- Exclusive: {'yes' if exposure.exclusive else 'no'}")
        lines.append("")
    lines.append("## IOCTL codes")
    rows = _ioctl_rows(report)
    if rows:
        if report.ioctl_mode == "dataflow":
            lines.append("_Codes are compared against IoControlCode (data flow followed from the handler)._")
        elif report.ioctl_mode == "heuristic":
            lines.append("_No IoControlCode data flow could be followed; codes are IOCTL-shaped constants found in "
                         "the handlers (heuristic)._")
        lines.append("")
        lines.append("| Code | Name | Device type | Function | Method | Access | Major | Confidence | Seen as | "
                     "In function | Handler | Length checks | First site | Uses |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for row in rows:
            info = row.info
            name = _ioctl_name(info)
            parts = []
            if row.handler is not None:
                parts.append(f"`{_addr(row.handler)}`")
            if row.callee is not None:
                parts.append(f"→ `{_addr(row.callee)}` {_md(names.get(row.callee, ''))}".rstrip())
            handler = " ".join(parts) or "-"
            checks = []
            if row.in_checks:
                checks.append(f"in {_len_text(row.in_checks)}")
            if row.out_checks:
                checks.append(f"out {_len_text(row.out_checks)}")
            majors = ", ".join(_major_short(m) for m in row.majors) or "-"
            lines.append(
                f"| `0x{info.code:08X}` | {_md(name)} | {_md(info.device_name)} | 0x{info.function:03X} | "
                f"{info.method_name} | {_md(info.access_name)} | {_md(majors) if row.majors else '-'} | {row.confidence} | "
                f"{_md(', '.join(row.contexts))} | {_md(row.function) or '-'} | {handler} | "
                f"{_md('; '.join(checks)) or '-'} | `{_addr(row.first.address)}` | {row.uses} |"
            )
    else:
        lines.append("No IOCTL codes recovered.")
    lines.append("")
    lines.append("## Risk findings")
    if report.risk.findings:
        lines.append("| Severity | Finding | Address | Details |")
        lines.append("|---|---|---|---|")
        for finding in report.risk.findings:
            where = f"`{_addr(finding.address)}`" if finding.address is not None else "-"
            lines.append(f"| {finding.severity.upper()} | {_md(finding.title)} | {where} | {_md(finding.detail, 600)} |")
    elif report.nothing_recovered:
        lines.append("Not assessed: nothing driver-specific was recovered.")
    else:
        lines.append("No findings.")
    applied = report.applied
    if applied is not None:
        lines.append("")
        lines.append("## Applied changes")
        lines.append(_applied_summary(applied) + ".")
        if applied.functions_created:
            lines.append("")
            lines.append("Functions created at handler addresses: "
                         + ", ".join(f"`{_addr(a)}`" for a in applied.functions_created[:32]))
        if applied.renamed:
            lines.append("")
            lines.append("| Address | Old name | New name |")
            lines.append("|---|---|---|")
            for address, old, new in applied.renamed[:500]:
                lines.append(f"| `{_addr(address)}` | {_md(old)} | {_md(new)} |")
        if applied.errors:
            lines.append("")
            lines.append("Errors:")
            lines.extend(f"- {_md(error, 300)}" for error in applied.errors[:20])
    if report.notes:
        lines.append("")
        lines.append("## Notes")
        lines.extend(f"- {_md(note, 400)}" for note in report.notes)
    lines.append("")
    lines.append("_Findings are heuristic review pointers, not confirmed vulnerabilities. The risk level is the "
                 "severity of the worst finding; the score adds per-category weights (see the README)._")
    return "\n".join(lines) + "\n"


def render_text(report: TriageReport, title: str = "Driver Triage") -> str:
    """Plain-text rendering for headless use and the plaintext fallback (same content as Markdown)."""
    names = _names_by_address(report)
    out: List[str] = [title, "=" * len(title)]
    if report.nothing_recovered:
        out.append("NOTHING DRIVER-SPECIFIC WAS RECOVERED - the risk is not assessed (this is not a clean result).")
    if report.view_name:
        out.append(f"Binary:       {_plain(report.view_name)}")
    out.append(f"Driver model: {_plain(_model_line(report))}")
    if report.subsystem:
        out.append(f"PE subsystem: {_plain(report.subsystem)}")
    out.append(f"Pointer size: {report.pointer_size * 8}-bit")
    out.append(f"Risk level:   {_risk_line(report)}")
    if report.options:
        out.append("Options:      " + _plain(", ".join(f"{k}={str(v).lower() if isinstance(v, bool) else v}"
                                                      for k, v in report.options), 600))
    for address in report.entry_points:
        out.append(f"Entry point:  {_addr(address)} {_plain(names.get(address, ''))}".rstrip())
    table = report.dispatch
    for entry in table.entries:
        name = names.get(entry.handler, "")
        fill = " (fill loop)" if entry.via_fill else ""
        out.append(f"  {entry.name:<34} -> {_addr(entry.handler)} {_plain(name)}".rstrip() + fill)
    for label, value in (("DriverUnload", table.unload), ("DriverStartIo", table.start_io),
                         ("AddDevice", table.add_device), ("FastIoDispatch", table.fast_io_dispatch),
                         ("FastIoDeviceControl", table.fast_io_device_control)):
        if value is not None:
            out.append(f"  {label:<34} -> {_addr(value)}")
    for store in table.overwritten[:64]:
        out.append(f"  overwritten: offset 0x{store.offset:x} = {_addr(store.value)} at {_addr(store.address)}")
    if report.wdf is not None:
        info = report.wdf
        rva = "-" if info.func_table_rva is None else f"0x{info.func_table_rva:x}"
        out.append(f"KMDF {info.version}: FuncCount {info.func_count}, "
                   f"{info.functions_symbol_name} at {_addr(info.func_table_va)} (RVA {rva})")
        out.append(f"  WDF_BIND_INFO at {_addr(report.wdf_bind_info_address)}: version {info.version}, "
                   f"FuncCount {info.func_count}, Size 0x{info.size:x}")
    for cb in sorted(report.callbacks, key=lambda c: (c.name, c.target, c.call_address)):
        out.append(f"  {_plain(_callback_label(cb)):<34} -> {_addr(cb.target)} (via {_plain(cb.source)} at "
                   f"{_addr(cb.call_address)})")
    if report.wdf_calls:
        counts = _wdf_call_counts(report)
        out.append(f"KMDF call sites resolved: {len(report.wdf_calls)}")
        for name in sorted(counts):
            out.append(f"  {_plain(name):<50} {counts[name]}")
    for handler in report.handlers:
        analysed = "-" if handler.facts is None else str(handler.facts.functions_analyzed)
        out.append(f"Handler: {MAJOR_FUNCTION_TABLE.get(handler.major, handler.major)} {_addr(handler.address)} "
                   f"{_plain(handler.name)} [{_framework_label(handler)}, {analysed} function(s)]")
    exposure = report.exposure
    if exposure is not None and not exposure.is_empty:
        # ``reasons`` are plugin-generated during analysis but are free text once a saved report is reloaded
        # (``TriageReport.from_json``), so they are sanitised like every other string in this renderer.
        out.append(f"Device exposure: {exposure.level}"
                   + (f" ({_plain('; '.join(exposure.reasons), 400)})" if exposure.reasons else ""))
        for label, values in (("devices", exposure.devices), ("links", exposure.links),
                              ("user-mode paths", exposure.user_paths), ("SDDL", exposure.sddl),
                              ("without FILE_DEVICE_SECURE_OPEN", exposure.missing_secure_open)):
            if values:
                out.append(f"  {label}: " + ", ".join(_plain(v, 300) for v in values))
        if exposure.interfaces:
            out.append(f"  device interfaces registered: {exposure.interfaces}")
        if exposure.exclusive is not None:
            out.append(f"  exclusive: {'yes' if exposure.exclusive else 'no'}")
    rows = _ioctl_rows(report)
    mode = f" ({report.ioctl_mode})" if report.ioctl_mode and rows else ""
    out.append(f"IOCTL codes: {len(rows)}{mode}")
    for row in rows:
        info = row.info
        majors = ",".join(_major_short(m) for m in row.majors)
        extra = []
        if majors:
            extra.append(majors)
        extra.append(", ".join(row.contexts))
        if row.function:
            extra.append(f"in {_plain(row.function)}")
        if row.handler is not None:
            extra.append(f"handler {_addr(row.handler)}")
        if row.callee is not None:
            extra.append(f"calls {_addr(row.callee)} {_plain(names.get(row.callee, ''))}".rstrip())
        if row.in_checks:
            extra.append(f"in-len {_len_text(row.in_checks)}")
        if row.out_checks:
            extra.append(f"out-len {_len_text(row.out_checks)}")
        extra.append(f"{row.uses} use(s)")
        out.append(f"  {info.label()}  [{row.confidence}] at {_addr(row.first.address)} ({'; '.join(extra)})")
    out.append(f"Findings: {len(report.risk.findings)}")
    for finding in report.risk.findings:
        where = f" @ {_addr(finding.address)}" if finding.address is not None else ""
        out.append(f"  [{finding.severity.upper()}] {_plain(finding.title)}{where}")
        out.append(f"      {_plain(finding.detail, 600)}")
    applied = report.applied
    if applied is not None:
        out.append(f"Applied: {_applied_summary(applied)}")
        if applied.functions_created:
            out.append("  functions created at handler addresses: "
                       + ", ".join(_addr(a) for a in applied.functions_created[:32]))
        for address, old, new in applied.renamed[:500]:
            out.append(f"  renamed {_addr(address)}: {_plain(old)} -> {_plain(new)}")
        for error in applied.errors[:20]:
            out.append(f"  error: {_plain(error, 300)}")
    for note in report.notes:
        out.append(f"Note: {_plain(note, 400)}")
    out.append("Findings are heuristic review pointers, not confirmed vulnerabilities. The risk level is the severity "
               "of the worst finding; the score adds per-category weights (see the README).")
    return "\n".join(out) + "\n"


def sites_from_candidates(candidates: Iterable[Any], function: int, confidence_of: Any) -> List[IoctlSite]:
    """Build :class:`IoctlSite` objects from ``ConstantUse`` candidates."""
    sites = []
    for candidate in candidates:
        confidence = confidence_of(candidate.value)
        if confidence is None:
            continue
        sites.append(IoctlSite(candidate.value, candidate.address, function, candidate.context, confidence))
    return sites


def fit_report(report: TriageReport, limit: int = MAX_REPORT_JSON) -> TriageReport:
    """``report`` itself when its JSON (:meth:`TriageReport.to_json`) fits in ``limit``
    characters; otherwise a copy that keeps the first IOCTL sites that fit, with a note
    that says how many of them were left out.  :data:`MAX_ITEMS` sites do not always fit in
    :data:`MAX_REPORT_JSON`, so a report is fitted before it is stored."""
    if len(report.to_json()) <= limit:
        return report
    total = len(report.ioctls)

    def note(kept: int) -> str:
        return (f"Only the first {kept} of {total} IOCTL sites are stored: the rest do not fit in the stored-report "
                f"size limit ({limit} characters of JSON); all of them were assessed.")

    # A note for ``kept`` sites is never longer than the note for ``total``, so reserving it is safe.
    used = len(replace(report, ioctls=(), notes=merge_notes([note(total)], report.notes)).to_json())
    kept = 0
    for site in report.ioctls:
        size = len(json.dumps(_site_to_dict(site), sort_keys=True, separators=(",", ":"))) + (1 if kept else 0)
        if used + size > limit:
            break
        used += size
        kept += 1
    return replace(report, ioctls=report.ioctls[:kept], notes=merge_notes([note(kept)], report.notes))


def merge_notes(*groups: Sequence[str]) -> Tuple[str, ...]:
    """Unique notes in order, each cut to the stored-report text limit and at most
    :data:`MAX_NOTES` of them (the last one then says how many were left out), so the
    report can always be read back by :meth:`TriageReport.from_dict`."""
    seen: Dict[str, None] = {}
    for group in groups:
        for note in group:
            if isinstance(note, str) and note:
                seen.setdefault(note[:_MAX_TEXT], None)
    notes = tuple(seen)
    if len(notes) <= MAX_NOTES:
        return notes
    kept = notes[:MAX_NOTES - 1]
    return kept + (f"... {len(notes) - len(kept)} more note(s) omitted.",)
