"""Binary Ninja adapter.

Converts Binary Ninja views, functions and IL into the plain models of
:mod:`driver_triage.core`, runs the core analyses and applies the results back
(names, prototypes, comments, highlights, tags, enum displays, symbols, types
and stored metadata).

Every Binary Ninja API call is guarded: an API that is missing or fails in a
particular Binary Ninja version degrades that one feature and is recorded in
the report notes instead of aborting the analysis.
"""

from __future__ import annotations

import contextlib
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Deque, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import binaryninja

from .core.analysis import (
    MIN_DATA_ADDRESS,
    WDF_REQUEST_TYPE_NAMES,
    GlobalStore,
    WdfCall,
    direct_callees,
    normalize_import_name,
    resolve_wdf_callbacks,
    scan_driver_object_stores,
    scan_wdf_calls,
    wdf_request_dispatch_types,
)
from .core.annotations import AnnotationLog, NewerLogError
from .core.dispatch import (
    CONTROL_MAJORS,
    IRP_MJ_DEVICE_CONTROL,
    IRP_MJ_INTERNAL_DEVICE_CONTROL,
    MAJOR_FUNCTION_TABLE,
    DispatchTable,
    DriverObjectStore,
    build_dispatch_table,
    fast_io_device_control_offset,
    suggest_handler_name,
)
from .core.errors import DriverTriageError, ParseError
from .core.exposure import (
    MAX_EXPOSURE_ITEMS,
    MAX_EXPOSURE_REASONS,
    DeviceCall,
    DeviceExposure,
    StringRef,
    assess_exposure,
    decode_counted,
    decode_utf16z,
    parse_unicode_string,
    scan_device_setup,
)
from .core.flow import (
    MAX_TRAVERSAL_NODES,
    RAISING_PROBES,
    BranchFacts,
    HandlerFacts,
    Label,
    call_name,
    framework_seeds,
)
from .core.graph import MAX_REBUILT, analyze_handler_graph, select_candidates
from .core.il import ILExpr, ILFunction, ILVar
from .core.ioctl import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    IOCTLInfo,
    decode_ioctl,
    heuristic_confidence,
    ioctl_symbol,
    normalize_constant,
)
from .core.model import detect_driver_model
from .core.options import AnalysisOptions
from .core.pe import in_except_scope, parse_pe_header, scan_scope_tables
from .core.prototypes import prototype_text, required_types, role_for_name
from .core.report import (
    MAX_ITEMS,
    AppliedChanges,
    CallbackEntry,
    IoctlSite,
    TriageReport,
    WdfCallSite,
    fit_report,
    merge_notes,
)
from .core.risk import (
    DANGEROUS_IMPORTS,
    LEVEL_NOT_ASSESSED,
    HandlerInfo,
    IntrinsicSite,
    RiskReport,
    assess_risk,
    classify_intrinsic,
)
from .core.tables import read_ioctl_table, scan_ioctl_tables
from .core.wdf import (
    KMDF_COMPONENT_NAME,
    WDF_FUNCTION_TABLE,
    WdfBindInfo,
    find_utf16_string,
    scan_wdf_bind_info,
    wdf_functions_struct_definition,
    wdf_pfn_type_name,
)

__all__ = [
    "METADATA_KEY", "REPORT_PRESENT_KEY", "ANNOTATIONS_KEY", "AnalysisCancelled", "ILConverter", "ApplyResult", "view_pointer_size",
    "view_image_base", "find_entry_functions", "collect_imports", "find_wdf_bind_info", "analyze_view",
    "apply_report", "store_report", "load_stored_report", "decode_constants_at", "comment_constants_at",
    "comment_constants_with_count", "decode_constants_with_confidence",
    "run_analysis", "remove_annotations", "wait_for_analysis", "TAG_TYPE", "TAG_TYPE_RISK", "ENUM_NAME",
    "IoctlConstant",
]

METADATA_KEY = "driver_triage.report"
#: Small marker stored next to the report, so a menu's is_valid check never reads the report itself.
REPORT_PRESENT_KEY = "driver_triage.report_present"
ANNOTATIONS_KEY = "driver_triage.annotations"
TAG_TYPE = "Driver Triage"
TAG_TYPE_RISK = "Driver Triage Risk"
_TAG_ICONS = {TAG_TYPE: "\U0001F6E1", TAG_TYPE_RISK: "⚠"}
ENUM_NAME = "DRIVER_TRIAGE_IOCTL"
_LOG_PREFIX = "[Driver Triage] "
ENTRY_NAMES = ("DriverEntry", "GsDriverEntry", "FxDriverEntry", "FxDriverEntryWorker")
GUARD_NAMES = (
    "__guard_dispatch_icall_fptr", "_guard_dispatch_icall", "_guard_dispatch_icall_nop",
    "__guard_xfg_dispatch_icall_fptr", "_guard_xfg_dispatch_icall_nop",
)
_PER_REGION_BYTES = 64 * 1024 * 1024
_TOTAL_SCAN_BYTES = 256 * 1024 * 1024
_MAX_SITES_ANNOTATED = 2000
_MAX_TAGS = 2000
_WDF_STRUCT_NAME = "WDFFUNCTIONS"
#: Bounds of the whole-binary privileged-instruction scan (MLIL statements are read, not converted).
_INTRINSIC_SCAN_FUNCTIONS = 50_000
_INTRINSIC_SCAN_INSTRUCTIONS = 5_000_000
_MAX_INTRINSIC_SITES = 4096
#: Converted IL nodes the :class:`ILConverter` cache may keep alive (a miss re-converts deterministically).
#: A converted node costs roughly 350 to 400 bytes of Python heap, so this keeps the cache near 200 MB.
_CACHE_NODE_LIMIT = 500_000
#: Code references read when collecting the functions that use an address.
_MAX_CODE_REFS = 100_000
#: Limits of a stored report (``TriageReport.from_dict``) that the analysis keeps to.
_MAX_REPORT_NAME = 512
_MAX_REPORT_ENTRY_POINTS = 64
_MAX_REPORT_HANDLERS = 256
#: :func:`remove_annotations` polls its progress/cancel callbacks every this many log rows.
_REMOVE_POLL_ROWS = 256

#: Imports that mark drivers whose I/O entry points are registered with a class library.
_FRAMEWORK_NOTES: Tuple[Tuple[str, str], ...] = (
    ("FltRegisterFilter", "This is a file-system minifilter (FltRegisterFilter): its FLT_REGISTRATION operation "
                          "callbacks and FltCreateCommunicationPort message handlers are not analysed."),
    ("NdisMRegisterMiniportDriver", "This is an NDIS miniport (NdisMRegisterMiniportDriver): OID requests reach "
                                    "MiniportOidRequest, which is not analysed."),
    ("NdisRegisterProtocolDriver", "This is an NDIS protocol driver: its protocol characteristics callbacks are not "
                                   "analysed."),
    ("StorPortInitialize", "This is a Storport miniport (StorPortInitialize): SRB/IOCTL handling in HwStartIo and "
                           "HwBuildIo is not analysed."),
)

ProgressFn = Callable[[str], None]
CancelFn = Callable[[], bool]

# Positional operand names used when an IL object lacks ``detailed_operands``
# (same names as the ``detailed_operands`` of the Binary Ninja Python API).
_OPERAND_FALLBACK: Dict[str, Tuple[str, ...]] = {
    "SET_VAR": ("dest", "src"), "SET_VAR_FIELD": ("dest", "offset", "src"),
    "SET_VAR_SPLIT": ("high", "low", "src"), "LOAD": ("src",), "LOAD_STRUCT": ("src", "offset"),
    "STORE": ("dest", "src"), "STORE_STRUCT": ("dest", "offset", "src"), "VAR": ("var",),
    "VAR_FIELD": ("src", "offset"), "VAR_SPLIT": ("high", "low"), "ADDRESS_OF": ("src",),
    "ADDRESS_OF_FIELD": ("src", "offset"), "CONST": ("constant",), "CONST_PTR": ("constant",),
    "FLOAT_CONST": ("constant",), "IMPORT": ("constant",), "EXTERN_PTR": ("constant", "offset"),
    "CALL": ("output", "dest", "params"), "TAILCALL": ("output", "dest", "params"),
    "CALL_UNTYPED": ("output", "dest", "params", "stack"), "TAILCALL_UNTYPED": ("output", "dest", "params", "stack"),
    "IF": ("condition", "true", "false"), "JUMP": ("dest",), "JUMP_TO": ("dest", "targets"),
    "RET": ("src",), "GOTO": ("dest",), "ZX": ("src",), "SX": ("src",), "LOW_PART": ("src",),
    "NEG": ("src",), "NOT": ("src",), "BOOL_TO_INT": ("src",), "INTRINSIC": ("output", "intrinsic", "params"),
    # HLIL
    "BLOCK": ("body",), "SWITCH": ("condition", "default", "cases"), "CASE": ("values", "body"),
    "WHILE": ("condition", "body"), "DO_WHILE": ("body", "condition"),
    "FOR": ("init", "condition", "update", "body"), "ASSIGN": ("dest", "src"), "VAR_INIT": ("dest", "src"),
    "VAR_DECLARE": ("var",), "DEREF": ("src",), "DEREF_FIELD": ("src", "offset", "member_index"),
    "STRUCT_FIELD": ("src", "offset", "member_index"), "ARRAY_INDEX": ("src", "index"),
}
for _binary in ("ADD", "SUB", "AND", "OR", "XOR", "LSL", "LSR", "ASR", "MUL", "DIVU", "DIVS", "MODU", "MODS",
                "CMP_E", "CMP_NE", "CMP_SLT", "CMP_ULT", "CMP_SLE", "CMP_ULE", "CMP_SGE", "CMP_UGE",
                "CMP_SGT", "CMP_UGT", "TEST_BIT"):
    _OPERAND_FALLBACK[_binary] = ("left", "right")


class AnalysisCancelled(DriverTriageError):
    """Raised when the user cancels a running analysis."""


def _log(level: str, message: str) -> None:
    func = getattr(binaryninja, f"log_{level}", None)
    if callable(func):
        try:
            func(_LOG_PREFIX + message)
        except Exception:  # logging must never break analysis
            pass


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _attr(obj: Any, name: str, default: Any = None) -> Any:
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


def _op_name(instr: Any) -> str:
    operation = _attr(instr, "operation")
    name = _attr(operation, "name")
    if not isinstance(name, str):
        name = str(operation)
    name = name.rsplit(".", 1)[-1]
    for prefix in ("MLIL_", "HLIL_", "LLIL_"):
        if name.startswith(prefix):
            return name[len(prefix):]
    return name


def _is_il(value: Any) -> bool:
    return _attr(value, "operation") is not None and not isinstance(value, (int, str, bytes))


def _is_variable(value: Any) -> bool:
    return _attr(value, "source_type") is not None and _attr(value, "storage") is not None


def _is_intrinsic(value: Any) -> bool:
    """``lowlevelil.ILIntrinsic`` (``arch`` + ``index``, ``name`` from the architecture)."""
    return _attr(value, "index") is not None and _attr(value, "arch") is not None and isinstance(
        _attr(value, "name"), str)


class ILConverter:
    """Translate Binary Ninja MLIL/HLIL into :mod:`driver_triage.core.il` objects."""

    def __init__(self, bv: Any, max_nodes: int = 200_000, max_depth: int = 96) -> None:
        self._bv = bv
        self.max_nodes = max_nodes
        self.max_depth = max_depth
        self._budget = 0
        self._truncated = False
        self._names: Dict[int, str] = {}
        self._cache: Dict[Tuple[str, int], Optional[ILFunction]] = {}
        self._cached_nodes = 0  # IL nodes held by the trees in ``_cache``

    # ----------------------------------------------------------------- symbols
    def symbol_name(self, address: int) -> str:
        if address in self._names:
            return self._names[address]
        name = ""
        try:
            symbol = self._bv.get_symbol_at(address)
            if symbol is not None:
                raw = _attr(symbol, "name", "") or _attr(symbol, "full_name", "")
                name = raw if isinstance(raw, str) else ""
        except Exception:
            name = ""
        if len(self._names) < 200_000:
            self._names[address] = name
        return name

    # --------------------------------------------------------------- variables
    def var(self, variable: Any) -> ILVar:
        if _attr(variable, "var") is not None and _attr(variable, "version") is not None:
            variable = variable.var  # SSA variable
        source = _attr(variable, "source_type")
        source_name = _attr(source, "name")
        if not isinstance(source_name, str):
            source_name = str(source)
        kind = {
            "StackVariableSourceType": "stack",
            "RegisterVariableSourceType": "register",
            "FlagVariableSourceType": "flag",
        }.get(source_name.rsplit(".", 1)[-1], "other")
        index = _int(_attr(variable, "index", 0))
        storage = _int(_attr(variable, "storage", 0))
        name = _attr(variable, "name", "")
        return ILVar(f"{kind}:{index}:{storage}", name if isinstance(name, str) else "", kind, storage)

    # ------------------------------------------------------------- expressions
    def _value(self, value: Any, depth: int) -> Any:
        if isinstance(value, bool) or isinstance(value, (int, float, str)):
            return value
        if value is None:
            return None
        if _is_il(value):
            return self._expr(value, depth + 1)
        if _is_variable(value) or (_attr(value, "var") is not None and _attr(value, "version") is not None):
            return self.var(value)
        if _is_intrinsic(value):
            return str(_attr(value, "name"))[:128]
        if isinstance(value, dict):
            items = list(value.items())[:4096]
            return tuple((self._value(k, depth), self._value(v, depth)) for k, v in items)
        if isinstance(value, (list, tuple)):
            return tuple(self._value(item, depth) for item in list(value)[:4096])
        return None

    def _operands(self, instr: Any, op: str) -> List[Tuple[str, Any]]:
        try:
            detailed = instr.detailed_operands
        except Exception:
            detailed = None
        if isinstance(detailed, (list, tuple)):
            result = []
            for item in detailed:
                if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[0], str):
                    result.append((item[0], item[1]))
            return result
        try:
            values = list(instr.operands)
        except Exception:
            return []
        names = _OPERAND_FALLBACK.get(op, ())
        return [(names[i] if i < len(names) else f"operand{i}", v) for i, v in enumerate(values)]

    def expr(self, instr: Any) -> ILExpr:
        """Convert one instruction tree with a fresh node budget."""
        self._budget = self.max_nodes
        self._truncated = False
        return self._expr(instr, 0)

    def _branch_address(self, instr: Any, index: Any) -> Optional[int]:
        """Address of MLIL instruction ``index`` (the target of an ``IF``)."""
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            return None
        function = _attr(instr, "function")
        if function is None:
            return None
        try:
            target = function[index]
        except Exception:
            return None
        address = _int(_attr(target, "address", 0))
        return address or None

    def _expr(self, instr: Any, depth: int) -> ILExpr:
        address = _int(_attr(instr, "address", 0))
        self._budget -= 1
        if self._budget < 0 or depth > self.max_depth:
            self._truncated = True
            return ILExpr("TRUNCATED", (), address, 0)
        op = _op_name(instr)
        fields: List[Tuple[str, Any]] = [(name, self._value(value, depth)) for name, value in self._operands(instr, op)]
        if op in ("CONST_PTR", "IMPORT", "EXTERN_PTR"):
            constant = next((v for k, v in fields if k == "constant"), None)
            if isinstance(constant, int) and not isinstance(constant, bool) and constant > 0:
                name = self.symbol_name(constant)
                if name:
                    fields.append(("name", name))
        elif op == "IF":
            for key in ("true", "false"):
                value = next((v for k, v in fields if k == key), None)
                target = self._branch_address(instr, value) if isinstance(value, int) else None
                if target is not None:
                    fields.append((f"{key}_address", target))
        return ILExpr(op, tuple(fields), address, _int(_attr(instr, "size", 0)))

    # --------------------------------------------------------------- functions
    def _params(self, func: Any) -> Tuple[ILVar, ...]:
        try:
            return tuple(self.var(v) for v in list(func.parameter_vars)[:64])
        except Exception:
            return ()

    def function(self, func: Any, level: str = "mlil") -> Optional[ILFunction]:
        start = _int(_attr(func, "start", 0))
        key = (level, start)
        if key in self._cache:
            return self._cache[key]
        result: Optional[ILFunction] = None
        used = 0
        try:
            il = func.mlil if level == "mlil" else func.hlil
        except Exception:
            il = None
        if il is not None:
            self._budget = self.max_nodes
            self._truncated = False
            body: List[ILExpr] = []
            try:
                root = _attr(il, "root") if level == "hlil" else None
                if root is not None:
                    body.append(self._expr(root, 0))
                else:
                    for instr in il.instructions:
                        if self._budget <= 0:
                            self._truncated = True
                            break
                        body.append(self._expr(instr, 0))
            except Exception as exc:
                _log("debug", f"IL conversion stopped at 0x{start:x}: {exc!r}")
                self._truncated = True
            name = _attr(func, "name", "")
            result = ILFunction(start, name if isinstance(name, str) else "", self._params(func), tuple(body),
                                level, self._truncated)
            used = max(0, self.max_nodes - self._budget)
        # Bound what the cache keeps alive: a tree is cached only while the cached trees stay under
        # _CACHE_NODE_LIMIT nodes (a cache miss re-converts the function, with the same result).
        if len(self._cache) < 50_000 and (result is None or self._cached_nodes + used <= _CACHE_NODE_LIMIT):
            self._cache[key] = result
            self._cached_nodes += used
        return result

    def mlil_function(self, func: Any) -> Optional[ILFunction]:
        return self.function(func, "mlil")

    def hlil_function(self, func: Any) -> Optional[ILFunction]:
        return self.function(func, "hlil")


# ------------------------------------------------------------------ view helpers


def view_pointer_size(bv: Any) -> int:
    for getter in (lambda: bv.arch.address_size, lambda: bv.address_size):
        try:
            value = getter()
        except Exception:
            continue
        if value in (4, 8) and not isinstance(value, bool):
            return value
    return 8


def view_image_base(bv: Any) -> int:
    for name in ("image_base", "start"):
        value = _attr(bv, name)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return 0


def _get_function_at(bv: Any, address: int) -> Any:
    try:
        return bv.get_function_at(address)
    except Exception:
        return None


def _functions_named(bv: Any, name: str) -> List[Any]:
    getter = _attr(bv, "get_functions_by_name")
    if callable(getter):
        try:
            return list(getter(name))
        except Exception:
            pass
    result = []
    try:
        for symbol in bv.get_symbols_by_name(name):
            func = _get_function_at(bv, _int(_attr(symbol, "address", 0)))
            if func is not None:
                result.append(func)
    except Exception:
        pass
    return result


def find_entry_functions(bv: Any) -> List[Any]:
    """The view's entry function plus well-known driver entry names (unique, ordered)."""
    candidates: List[Any] = []
    entry = _attr(bv, "entry_function")
    if entry is not None:
        candidates.append(entry)
    for name in ENTRY_NAMES:
        candidates.extend(_functions_named(bv, name))
    unique: Dict[int, Any] = {}
    for func in candidates:
        start = _int(_attr(func, "start", -1))
        if start >= 0 and start not in unique:
            unique[start] = func
    return list(unique.values())


def collect_imports(bv: Any) -> List[str]:
    """Normalised names of imported functions and data."""
    names: Set[str] = set()
    symbol_type = _attr(binaryninja, "SymbolType")
    for type_name in ("ImportAddressSymbol", "ImportedFunctionSymbol", "ImportedDataSymbol"):
        sym_type = _attr(symbol_type, type_name)
        if sym_type is None:
            continue
        try:
            symbols = bv.get_symbols_of_type(sym_type)
        except Exception:
            continue
        for symbol in list(symbols)[:100_000]:
            name = normalize_import_name(_attr(symbol, "name", ""))
            if name:
                names.add(name)
    return sorted(names)


def _guard_addresses(bv: Any) -> Set[int]:
    result: Set[int] = set()
    for name in GUARD_NAMES:
        try:
            for symbol in bv.get_symbols_by_name(name):
                address = _int(_attr(symbol, "address", 0))
                if address:
                    result.add(address)
        except Exception:
            continue
    return result


def _regions(bv: Any, code: Optional[bool] = None) -> List[Tuple[int, int]]:
    """``(start, length)`` of sections (``code`` filters by code semantics), or segments."""
    regions: List[Tuple[int, int]] = []
    sections = _attr(bv, "sections")
    try:
        values = list(sections.values()) if hasattr(sections, "values") else []
    except Exception:
        values = []
    for section in values:
        start = _int(_attr(section, "start", 0))
        length = _int(_attr(section, "length", 0)) or max(0, _int(_attr(section, "end", 0)) - start)
        if length <= 0:
            continue
        if code is not None:
            semantics = str(_attr(_attr(section, "semantics"), "name", _attr(section, "semantics")))
            is_code = "Code" in semantics
            if is_code != code:
                continue
        regions.append((start, length))
    if not regions and code is None:
        try:
            segments = list(bv.segments)
        except Exception:
            segments = []
        for segment in segments:
            start = _int(_attr(segment, "start", 0))
            length = max(0, _int(_attr(segment, "end", 0)) - start)
            if length > 0:
                regions.append((start, length))
    return sorted(set(regions))


def _read(bv: Any, address: int, length: int) -> bytes:
    try:
        data = bv.read(address, length)
    except Exception:
        return b""
    return bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""


def _read_pointer(bv: Any, address: int, pointer_size: int) -> Optional[int]:
    data = _read(bv, address, pointer_size)
    if len(data) != pointer_size:
        return None
    return int.from_bytes(data, "little")


def _is_code_address(bv: Any, address: int, regions: Optional[Sequence[Tuple[int, int]]] = None) -> bool:
    """``True`` for a function start or an address in a code section. ``regions`` are the code
    sections (``_regions(bv, code=True)``) when the caller already has them: reading
    ``bv.sections`` builds every Section object anew, so a loop must not do it per address."""
    if _get_function_at(bv, address) is not None:
        return True
    for start, length in (_regions(bv, code=True) if regions is None else regions):
        if start <= address < start + length:
            return True
    return False


def find_wdf_bind_info(bv: Any, pointer_size: int, image_base: int,
                       check: Optional[Callable[[], None]] = None) -> Optional[Tuple[int, WdfBindInfo]]:
    """Locate the client's ``WDF_BIND_INFO`` via the ``L"KmdfLibrary"`` component string.

    ``check`` is called between regions and between search windows; it may raise to cancel."""
    blobs: List[Tuple[int, bytes]] = []
    total = 0
    components: List[int] = []
    for start, length in _regions(bv):
        if check is not None:
            check()
        size = min(length, _PER_REGION_BYTES)
        if total + size > _TOTAL_SCAN_BYTES:
            break
        data = _read(bv, start, size)
        total += len(data)
        if not data:
            continue
        blobs.append((start, data))
        for offset in find_utf16_string(data, KMDF_COMPONENT_NAME, max_hits=8, check=check):
            components.append(start + offset)
    for component in components:
        for start, data in blobs:
            if check is not None:
                check()
            try:
                hits = scan_wdf_bind_info(data, base_va=start, pointer_size=pointer_size, component_va=component,
                                          image_base=image_base, max_results=4, check=check)
            except ParseError:
                continue
            if hits:
                return start + hits[0].offset, hits[0]
    return None


def _functions_referencing(bv: Any, address: int, limit: int) -> List[Any]:
    """The lowest-addressed ``limit`` functions referencing ``address`` (sorted before capping, so the
    choice does not depend on the order in which Binary Ninja returns the references)."""
    found: Dict[int, Any] = {}
    try:
        for count, ref in enumerate(bv.get_code_refs(address)):
            if count >= _MAX_CODE_REFS:
                break
            func = _attr(ref, "function")
            start = _int(_attr(func, "start", -1))
            if func is not None and start >= 0:
                found.setdefault(start, func)
    except Exception:
        pass
    return [found[key] for key in sorted(found)][:limit]


def _all_functions(bv: Any, limit: int) -> List[Any]:
    """The lowest-addressed ``limit`` functions of the view (sorted before capping)."""
    try:
        funcs = list(bv.functions)
    except Exception:
        return []
    return sorted(funcs, key=lambda f: _int(_attr(f, "start", 0)))[:limit]


def _function_name(func: Any) -> str:
    name = _attr(func, "name", "")
    return name if isinstance(name, str) else ""


def wait_for_analysis(bv: Any, progress: Optional[ProgressFn] = None) -> Optional[str]:
    """Let Binary Ninja finish its auto-analysis; returns a note when it is still busy."""
    waiter = _attr(bv, "update_analysis_and_wait")
    if callable(waiter):
        if progress is not None:
            try:
                progress("waiting for Binary Ninja's analysis")
            except Exception:
                pass
        try:
            waiter()
        except Exception as exc:
            return f"Waiting for Binary Ninja's analysis failed ({exc!r}); results may be incomplete."
    state = _attr(_attr(bv, "analysis_progress"), "state")
    name = str(_attr(state, "name", state)) if state is not None else ""
    if name and not name.endswith("IdleState"):
        return (f"Binary Ninja's analysis was not idle ({name.rsplit('.', 1)[-1]}); functions or IL may be missing, "
                f"so re-run Analyze Driver once the analysis has finished.")
    return None


# ----------------------------------------------------------------- the analysis


@dataclass
class _Context:
    bv: Any
    options: AnalysisOptions
    converter: ILConverter
    pointer_size: int
    progress: Optional[ProgressFn]
    cancelled: Optional[CancelFn]
    notes: List[str] = field(default_factory=list)
    functions_used: int = 0
    budget_hit: bool = False
    expanded: Set[Tuple[int, int]] = field(default_factory=set)
    global_stores: List[GlobalStore] = field(default_factory=list)
    fast_io_fields: List[Tuple[int, int]] = field(default_factory=list)
    wdf: Optional[WdfBindInfo] = None
    guards: Set[int] = field(default_factory=set)
    wdf_cache: Dict[int, Tuple[WdfCall, ...]] = field(default_factory=dict)
    created: List[int] = field(default_factory=list)
    #: ``(region start, table)`` found by the data-section table scan (run once per analysis)
    scanned_tables: Optional[List[Tuple[int, Any]]] = None
    #: code sections (``_regions(bv, code=True)``), read once per analysis by :func:`_table_sites`
    code_regions: Optional[List[Tuple[int, int]]] = None
    #: handler address -> (``"create"`` or ``"enable"``, error text or ``""``) from :func:`_prepare_handlers`
    prepared: Dict[int, Tuple[str, str]] = field(default_factory=dict)

    def check(self, message: str = "") -> None:
        if self.cancelled is not None:
            try:
                stop = bool(self.cancelled())
            except Exception:
                stop = False
            if stop:
                raise AnalysisCancelled("analysis cancelled")
        if message and self.progress is not None:
            try:
                self.progress(message)
            except Exception:
                pass

    def warn(self, message: str) -> None:
        """A note for data a cap or a failed read left out: logged at warn level and kept in the report."""
        self.notes.append(message)
        _log("warn", message)

    def take_budget(self) -> bool:
        if self.functions_used >= self.options.max_functions:
            self.budget_hit = True
            return False
        self.functions_used += 1
        return True

    def wdf_calls(self, ir: ILFunction) -> Tuple[WdfCall, ...]:
        if self.wdf is None:
            return ()
        cached = self.wdf_cache.get(ir.start)
        if cached is None:
            cached = scan_wdf_calls(ir, self.wdf.func_table_va, self.pointer_size, self.wdf.func_count, self.guards)
            if len(self.wdf_cache) < 50_000:
                self.wdf_cache[ir.start] = cached
        return cached

    def wdf_names(self, ir: ILFunction) -> Dict[int, str]:
        return {call.address: call.name for call in self.wdf_calls(ir)}


def _expand_stores(ctx: _Context, func: Any, param_index: int, depth: int, active: Set[Tuple[int, int]]) -> List[DriverObjectStore]:
    start = _int(_attr(func, "start", 0))
    key = (start, param_index)
    if key in active or not ctx.take_budget():
        return []
    ctx.check()
    ctx.expanded.add(key)
    ir = ctx.converter.mlil_function(func)
    if ir is None:
        ctx.notes.append(f"MLIL unavailable for function at 0x{start:x}; its DRIVER_OBJECT stores were not scanned.")
        return []
    if ir.truncated:
        ctx.notes.append(f"IL of function at 0x{start:x} exceeded the node budget and was truncated "
                         f"(raise driver_triage.maxIlNodes).")
    active.add(key)
    try:
        scan = scan_driver_object_stores(ir, param_index, ctx.pointer_size)
        _note_dropped_stores(ctx, start, scan.dropped_global_stores, len(scan.global_stores))
        ctx.global_stores.extend(scan.global_stores)
        ctx.fast_io_fields.extend(scan.fast_io_fields)
        stores: List[DriverObjectStore] = []
        for event in scan.events:
            if isinstance(event, DriverObjectStore):
                stores.append(event)
            elif depth < ctx.options.max_call_depth:
                callee = _get_function_at(ctx.bv, event.target)
                if callee is not None:
                    stores.extend(_expand_stores(ctx, callee, event.param_index, depth + 1, active))
        return stores
    finally:
        active.discard(key)


def _note_dropped_stores(ctx: _Context, start: int, dropped: int, kept: int) -> None:
    if dropped:
        ctx.warn(f"The function at 0x{start:x} makes at least {dropped + kept} constant stores to global addresses; "
                 f"only the first {kept} were tracked, so FastIoDispatch members set by later stores may be missed.")


def _fast_io_device_control(ctx: _Context, dispatch: DispatchTable) -> Optional[int]:
    """Resolve ``FAST_IO_DISPATCH.FastIoDeviceControl`` from stores or the static table."""
    offset = fast_io_device_control_offset(ctx.pointer_size)
    candidates: List[int] = []
    for field_offset, value in ctx.fast_io_fields:  # pool/var table filled in the scanned code
        if field_offset == offset:
            candidates.append(value)
    table = dispatch.fast_io_dispatch
    if table is not None and table >= MIN_DATA_ADDRESS:
        member = table + offset
        for store in ctx.global_stores:
            if store.address == member:
                candidates.append(store.value)
        if not candidates:
            for func in _functions_referencing(ctx.bv, member, 16):  # filled in a function that was not followed
                ir = ctx.converter.mlil_function(func)
                if ir is None:
                    continue
                if not ir.params:  # global stores do not depend on the DRIVER_OBJECT parameter
                    ir = replace(ir, params=(ILVar("driver-triage:none", "", "other", 0),))
                scan = scan_driver_object_stores(ir, 0, ctx.pointer_size)
                _note_dropped_stores(ctx, ir.start, scan.dropped_global_stores, len(scan.global_stores))
                candidates.extend(s.value for s in scan.global_stores if s.address == member)
        if not candidates:
            static = _read_pointer(ctx.bv, member, ctx.pointer_size)
            if static:
                candidates.append(static)
    for value in reversed(candidates):  # the last store wins
        if value and _is_code_address(ctx.bv, value):
            return value
    return None


@dataclass(frozen=True)
class _Spec:
    major: int
    address: int
    framework: str
    role: str  # name used for the handler (callback name or dispatch role)
    seeds: Tuple[Tuple[int, Label], ...]


def _handler_specs(dispatch: DispatchTable, callbacks: Sequence[CallbackEntry], dispatch_types: Set[int]
                   ) -> List[_Spec]:
    specs: List[_Spec] = []
    seen: Set[Tuple[int, int, str]] = set()

    def add(major: int, address: int, framework: str, role: str, seeds: Mapping[int, Label]) -> None:
        key = (major, address, framework)
        if key not in seen:
            seen.add(key)
            specs.append(_Spec(major, address, framework, role, tuple(sorted(seeds.items()))))

    for major in CONTROL_MAJORS:
        address = dispatch.handler_for(major)
        if address is not None:
            add(major, address, "wdm", MAJOR_FUNCTION_TABLE[major], framework_seeds("wdm"))
    if dispatch.fast_io_device_control is not None:
        add(IRP_MJ_DEVICE_CONTROL, dispatch.fast_io_device_control, "fastio", "FastIoDeviceControl",
            framework_seeds("fastio"))
    names = {cb.name for cb in callbacks}
    priority = {"EvtIoDeviceControl": 0, "EvtIoInternalDeviceControl": 1, "EvtIoInCallerContext": 2, "EvtIoDefault": 3}
    for cb in sorted(callbacks, key=lambda c: (priority.get(c.name, 9), c.name, c.target)):
        if cb.name == "EvtIoDeviceControl":
            add(IRP_MJ_DEVICE_CONTROL, cb.target, "kmdf", cb.name, framework_seeds("kmdf"))
        elif cb.name == "EvtIoInternalDeviceControl":
            add(IRP_MJ_INTERNAL_DEVICE_CONTROL, cb.target, "kmdf", cb.name, framework_seeds("kmdf"))
        elif cb.name == "EvtIoInCallerContext":
            add(IRP_MJ_DEVICE_CONTROL, cb.target, "kmdf", cb.name, {})
        elif cb.name == "EvtIoDefault" and ("EvtIoDeviceControl" not in names or 0x0E in dispatch_types):
            add(IRP_MJ_DEVICE_CONTROL, cb.target, "kmdf", cb.name, {})
        elif cb.name == "EvtDeviceWdmIrpPreprocess" and cb.major in CONTROL_MAJORS:
            add(cb.major, cb.target, "wdm", cb.name, framework_seeds("wdm"))  # type: ignore[arg-type]
    return specs


def _prepare_handlers(ctx: _Context, addresses: Sequence[int]) -> None:
    """Create the missing handler functions and re-enable skipped analysis of handlers (when
    allowed) in ONE undo group, then wait for Binary Ninja's analysis once; the outcome of
    each address is kept in ``ctx.prepared`` for :func:`_ensure_function`."""
    if not ctx.options.create_missing_functions:
        return
    bv = ctx.bv
    todo: List[Tuple[int, Any]] = []
    for address in dict.fromkeys(addresses):
        func = _get_function_at(bv, address)
        if func is None or _attr(func, "analysis_skipped") is True:
            todo.append((address, func))
    if not todo:
        return
    maker = _attr(bv, "create_user_function") or _attr(bv, "add_function")
    changed = False
    with _undo_scope(bv):
        for address, func in todo:
            action = "create" if func is None else "enable"
            if func is None and not callable(maker):
                continue
            try:
                if func is None:
                    maker(address)
                else:
                    func.analysis_skipped = False
                changed = True
                ctx.prepared[address] = (action, "")
            except Exception as exc:
                ctx.prepared[address] = (action, repr(exc))
    waiter = _attr(bv, "update_analysis_and_wait")
    if changed and callable(waiter):
        try:
            waiter()
        except Exception as exc:
            ctx.notes.append(f"Waiting for Binary Ninja's analysis of the created or re-enabled handler functions "
                             f"failed: {exc!r}")


def _ensure_function(ctx: _Context, address: int) -> Any:
    """The function at ``address``; creates it / re-enables skipped analysis when allowed
    (through :func:`_prepare_handlers`, which batches every handler into one undo group)."""
    bv = ctx.bv
    if address not in ctx.prepared:
        _prepare_handlers(ctx, [address])
    action, error = ctx.prepared.pop(address, ("", ""))
    func = _get_function_at(bv, address)
    if func is None:
        if not ctx.options.create_missing_functions:
            ctx.notes.append(f"No function defined at handler address 0x{address:x}; create one there (P) or enable "
                             f"'Create missing handler functions' and re-run.")
            return None
        if error:
            ctx.notes.append(f"Could not create a function at handler address 0x{address:x}: {error}")
        ctx.notes.append(f"No function defined at handler address 0x{address:x}.")
        return None
    if action == "create" and not error:
        ctx.created.append(address)
        ctx.notes.append(f"Created a function at handler address 0x{address:x} (it was referenced as a handler "
                         f"but undefined).")
    elif action == "enable":
        if error:
            ctx.notes.append(f"Analysis of 0x{address:x} was skipped by Binary Ninja (analysis.limits) and could "
                             f"not be re-enabled: {error}")
        else:
            ctx.notes.append(f"Binary Ninja had skipped analysis of 0x{address:x} (analysis.limits); it was "
                             f"re-enabled for this handler.")
    elif _attr(func, "analysis_skipped") is True and not ctx.options.create_missing_functions:
        ctx.notes.append(f"Analysis of handler 0x{address:x} was skipped by Binary Ninja (analysis.limits); "
                         f"open it and choose to analyse it anyway, then re-run.")
    return func


def _loader(ctx: _Context) -> Callable[[int], Optional[Tuple[Optional[ILFunction], Optional[ILFunction]]]]:
    def load(start: int) -> Optional[Tuple[Optional[ILFunction], Optional[ILFunction]]]:
        func = _get_function_at(ctx.bv, start)
        if func is None:
            return None
        return ctx.converter.mlil_function(func), ctx.converter.hlil_function(func)
    return load


def _site_confidence(use: Any) -> Optional[str]:
    """Derived (``IoControlCode``) and table sites are high confidence; heuristic
    constants get :func:`heuristic_confidence`, so a documented code never lifts a
    low-confidence shape such as ``x == 0x10000`` without data flow behind it."""
    if use.context == "function":
        return CONFIDENCE_MEDIUM if use.value >> 16 else CONFIDENCE_LOW
    if use.derived or use.context == "table":
        return CONFIDENCE_HIGH
    return heuristic_confidence(use.value)


def _handler_label(name: str, role: str) -> str:
    """Name for a handler row: the function's name plus the callback role it was
    registered as (``sub_140003800 (EvtIoInCallerContext)``) when the name does not say it."""
    if not name:
        return role
    if not role or role in name or role.startswith("IRP_MJ_"):
        return name
    return f"{name} ({role})"


@dataclass
class _HandlerRun:
    spec: _Spec
    name: str
    facts: Optional[HandlerFacts]
    sites: List[IoctlSite]
    mode: str
    method_unchecked: bool


def _function_names(ctx: _Context, starts: Sequence[int]) -> Dict[int, str]:
    names = {}
    for start in starts:
        func = _get_function_at(ctx.bv, start)
        if func is not None:
            names[start] = _function_name(func)
    return names


def _table_sites(ctx: _Context, spec: _Spec, tables: Sequence[Tuple[int, Any]]) -> List[IoctlSite]:
    sites: List[IoctlSite] = []
    if ctx.code_regions is None:
        ctx.code_regions = _regions(ctx.bv, code=True)
    regions = ctx.code_regions
    # Several compare sites (in one or many functions) often name the same table: read it once.
    read_tables: Dict[Tuple[int, int, int], Any] = {}
    for start, ref in tables:
        ctx.check()
        key = (ref.base, ref.stride, ref.code_offset)
        if key in read_tables:
            table = read_tables[key]
        else:
            try:
                table = read_ioctl_table(lambda a, n: _read(ctx.bv, a, n), ref.base, ref.stride, ref.code_offset,
                                         ctx.pointer_size, lambda a: _is_code_address(ctx.bv, a, regions))
            except ParseError:
                table = None
            read_tables[key] = table
        if table is None:
            continue
        if table.truncated:
            ctx.warn(f"IOCTL dispatch table at 0x{table.base:x}: at least {len(table.entries)} entr(y/ies), stride "
                     f"0x{table.stride:x} (compared at 0x{ref.address:x}); the read stopped at the entry cap or at "
                     f"unreadable data before a terminator, so later entries are not reported.")
        else:
            ctx.notes.append(f"IOCTL dispatch table at 0x{table.base:x}: {len(table.entries)} entr(y/ies), stride "
                             f"0x{table.stride:x} (compared at 0x{ref.address:x}).")
        for entry in table.entries:
            sites.append(IoctlSite(entry.code, entry.address, start, "table", CONFIDENCE_HIGH, spec.major, True,
                                   entry.handler, entry.handler))
    return sites


def _scanned_tables(ctx: _Context) -> List[Tuple[int, Any]]:
    """``{code, handler}`` arrays in the view's non-code sections.  The scan does not depend
    on the handler, so it runs once per analysis (cached in ``ctx``); it can be cancelled."""
    if ctx.scanned_tables is None:
        found: List[Tuple[int, Any]] = []
        total = 0
        for start, length in _regions(ctx.bv, code=False):
            ctx.check()
            size = min(length, 4 * 1024 * 1024)
            if total + size > 16 * 1024 * 1024:
                break
            total += size
            data = _read(ctx.bv, start, size)
            if not data:
                continue
            try:
                tables = scan_ioctl_tables(data, start, ctx.pointer_size,
                                           lambda a: _get_function_at(ctx.bv, a) is not None, check=ctx.check)
            except ParseError:
                continue
            if getattr(tables, "capped", False):
                ctx.warn(f"The data scan of the section at 0x{start:x} found at least {len(tables)} possible IOCTL "
                         f"dispatch tables and stopped there; later tables in it are not reported.")
            found.extend((start, table) for table in tables)
        ctx.scanned_tables = found
    return ctx.scanned_tables


def _scan_tables_fallback(ctx: _Context, spec: _Spec) -> List[IoctlSite]:
    """Look for ``{code, handler}`` arrays in data sections when nothing else was found."""
    sites: List[IoctlSite] = []
    for _start, table in _scanned_tables(ctx):
        if table.truncated:
            ctx.warn(f"Possible IOCTL dispatch table at 0x{table.base:x} (at least {len(table.entries)} entries; the "
                     f"walk stopped at the entry cap) found by scanning data; it is not tied to a comparison in the "
                     f"handler.")
        else:
            ctx.notes.append(f"Possible IOCTL dispatch table at 0x{table.base:x} ({len(table.entries)} entries) "
                             f"found by scanning data; it is not tied to a comparison in the handler.")
        for entry in table.entries:
            sites.append(IoctlSite(entry.code, entry.address, spec.address, "table", CONFIDENCE_MEDIUM, spec.major,
                                   False, entry.handler, entry.handler))
    return sites


def _analyze_spec(ctx: _Context, spec: _Spec, position: int = 1, total: int = 1) -> _HandlerRun:
    ctx.check(f"analysing {spec.role} handler at 0x{spec.address:x} ({position}/{total})")
    func = _ensure_function(ctx, spec.address)
    if func is None:
        return _HandlerRun(spec, "", None, [], "", False)
    result = analyze_handler_graph(
        spec.address, _loader(ctx), pointer_size=ctx.pointer_size, seeds=dict(spec.seeds),
        strict=ctx.options.strict_ioctl_filter, max_depth=ctx.options.max_call_depth,
        max_functions=ctx.options.max_functions, wdf_calls=ctx.wdf_names if ctx.wdf is not None else None,
        check=ctx.check,
        # the traversal must cover what the converter produced (x2 for the TRUNCATED marker nodes)
        max_nodes=max(MAX_TRAVERSAL_NODES, 2 * ctx.options.max_il_nodes),
    )
    if result.budget_hit:
        ctx.budget_hit = True
    for start in result.truncated:
        ctx.notes.append(f"IL of function at 0x{start:x} exceeded the node budget and was truncated; IOCTL codes and "
                         f"handler facts from it may be incomplete (raise driver_triage.maxIlNodes).")
    for start in result.capped:
        codes = len({use.value for owner, use in result.candidates if owner == start})
        ctx.warn(f"The function at 0x{start:x} has more IOCTL candidates, partial code comparisons, dispatch tables "
                 f"or branch code than the per-function caps allow: at least {codes} IOCTL code(s) are reported "
                 f"from it, the rest are left out, and the facts of over-large branches are not assessed.")
    selected = select_candidates(result.candidates, result.partials)
    if selected.truncated:
        numbers = len({use.value & 0xFFF for _, use in result.candidates if use.context == "function"})
        ctx.notes.append(f"Function-number dispatch in the handler at 0x{spec.address:x}: {numbers} function numbers "
                         f"x {len(selected.device_types)} device types exceeded {MAX_REBUILT} rebuilt codes; the rest "
                         f"are not reported.")
    names = _function_names(ctx, sorted({start for start, _ in selected.uses}))
    sites: List[IoctlSite] = []
    for start, use in selected.uses:
        confidence = _site_confidence(use)
        if confidence is None:
            continue
        sites.append(IoctlSite(use.value, use.address, start, use.context, confidence, spec.major, use.derived,
                               use.handler, use.callee, use.branch, names.get(start, "")[:_MAX_REPORT_NAME]))
    sites.extend(_table_sites(ctx, spec, result.tables))
    if not sites and not result.tables and selected.mode == "heuristic":
        sites.extend(_scan_tables_fallback(ctx, spec))
    return _HandlerRun(spec, _function_name(func), result.facts, sites, selected.mode if sites else "",
                       selected.method_unchecked)


def _resolve_string(bv: Any, ref: StringRef, pointer_size: int) -> Optional[str]:
    try:
        if ref.kind == "wchar":
            return decode_utf16z(_read(bv, ref.address, 1026))
        length, buffer = parse_unicode_string(_read(bv, ref.address, 2 * pointer_size), pointer_size)
        if not buffer:
            return None
        return decode_counted(_read(bv, buffer, length), length)
    except ParseError:
        return None


def _exposure(ctx: _Context, roots: Sequence[int], framework: str) -> Tuple[Optional[DeviceExposure], List[str]]:
    """Device-creation calls in the entry/AddDevice call graphs, and every
    ``RtlInitUnicodeString`` string found there."""
    calls: List[DeviceCall] = []
    init: List[StringRef] = []
    applies = False
    seen: Set[int] = set()
    queue: Deque[Tuple[int, int]] = deque((r, 0) for r in roots)
    budget = ctx.options.max_functions
    while queue and len(seen) < budget:
        start, depth = queue.popleft()
        if start in seen:
            continue
        seen.add(start)
        ctx.check()
        func = _get_function_at(ctx.bv, start)
        if func is None:
            continue
        ir = ctx.converter.mlil_function(func)
        if ir is None:
            continue
        try:
            scan = scan_device_setup(ir, ctx.pointer_size, ctx.wdf_names(ir))
        except (ParseError, TypeError):
            continue
        if scan.skipped_statements:
            ctx.warn(f"The device-setup scan of the function at 0x{start:x} stopped after "
                     f"{len(ir.body) - scan.skipped_statements} statements; {scan.skipped_statements} later "
                     f"statement(s) were not checked for device-creation calls.")
        if scan.dropped_calls:
            ctx.warn(f"The function at 0x{start:x} makes at least {len(scan.calls) + scan.dropped_calls} "
                     f"device-setup calls; only the first {len(scan.calls)} were assessed.")
        calls.extend(scan.calls)
        init.extend(scan.init_strings)
        applies = applies or scan.applies_security
        if depth < ctx.options.max_call_depth + 1:
            queue.extend((target, depth + 1) for target in direct_callees(ir, ctx.pointer_size) if target not in seen)
    strings: Dict[Tuple[str, int], str] = {}
    for call in calls:
        for _, ref in call.strings:
            text = _resolve_string(ctx.bv, ref, ctx.pointer_size)
            if text is not None:
                strings[(ref.kind, ref.address)] = text
    init_texts = [t for t in (_resolve_string(ctx.bv, ref, ctx.pointer_size) for ref in init[:4096]) if t]
    if not calls:
        return None, init_texts
    exposure = assess_exposure(calls, strings, applies_security=applies, framework=framework)
    for label, count in exposure.omitted:
        ctx.warn(f"Device exposure: at least {count} {label}; the report lists only the first "
                 f"{MAX_EXPOSURE_REASONS if label == 'exposure reasons' else MAX_EXPOSURE_ITEMS}.")
    return exposure, init_texts


def _runtime_routines(ctx: _Context, init_texts: Sequence[str], imports: Sequence[str]) -> List[str]:
    if "MmGetSystemRoutineAddress" not in imports:
        return []
    found = {text for text in init_texts if text in DANGEROUS_IMPORTS}
    total = 0
    blobs = []
    for start, length in _regions(ctx.bv, code=False) or _regions(ctx.bv):
        ctx.check()
        size = min(length, _PER_REGION_BYTES)
        if total + size > _TOTAL_SCAN_BYTES:
            break
        total += size
        data = _read(ctx.bv, start, size)
        if data:
            blobs.append(data)
    for name in DANGEROUS_IMPORTS:
        if name in found or name in imports:
            continue
        ctx.check()
        for data in blobs:
            # windowed search: no single C-level find over a whole region, and cancellable between windows
            if find_utf16_string(data, name, max_hits=1, check=ctx.check):
                found.add(name)
                break
    return sorted(found)


def _probes_outside_try(ctx: _Context, handlers: Sequence[HandlerInfo], image_base: int, header: Any
                        ) -> List[Tuple[int, str]]:
    """``ProbeForRead``/``ProbeForWrite`` call sites in handler graphs that no ``__except`` covers (x64)."""
    if header is None or header.machine != 0x8664 or not header.exception_size:
        return []
    sites = set()
    for handler in handlers:
        if handler.facts is not None:
            sites.update(handler.facts.probe_sites)
    if not sites:
        return []
    try:
        scan = scan_scope_tables(lambda rva, n: _read(ctx.bv, image_base + rva, n), header.exception_rva,
                                 header.exception_size, size_of_image=header.size_of_image or 0xFFFFFFFF)
    except ParseError as exc:
        ctx.warn(f"The exception directory could not be read ({exc}); whether the {len(sites)} ProbeForRead/"
                 f"ProbeForWrite call site(s) run inside __try was not assessed.")
        return []
    result = []
    unknown = []
    for address in sorted(sites):
        rva = address - image_base
        if in_except_scope(rva, scan.scopes):
            continue
        if scan.is_unknown(rva):  # its function's scope records are unknown: not assessed, never "outside"
            unknown.append(address)
            continue
        result.append((address, _probe_name_at(ctx, address)))
    if scan.skipped or scan.capped:
        where = ", ".join(f"0x{a:x}" for a in unknown[:16]) + (" ..." if len(unknown) > 16 else "")
        ctx.warn(f"The __try scope records of at least {scan.skipped} function(s) or fragment(s) could not be read"
                 + (" (the scope scan reached its cap)" if scan.capped else "")
                 + (f"; {len(unknown)} probe site(s) in them were not assessed: {where}." if unknown else "."))
    return result


def _probe_name_at(ctx: _Context, address: int) -> str:
    try:
        funcs = ctx.bv.get_functions_containing(address)
    except Exception:
        funcs = None
    for func in funcs or []:
        ir = ctx.converter.mlil_function(func)
        if ir is None:
            continue
        for stmt in ir.body:
            if stmt.address == address:
                name = call_name(stmt)
                if name in RAISING_PROBES:
                    return name
    return "ProbeForRead/ProbeForWrite"


def _intrinsic_name(instr: Any) -> str:
    intrinsic = _attr(instr, "intrinsic")
    name = intrinsic if isinstance(intrinsic, str) else _attr(intrinsic, "name", "")
    return name[:128] if isinstance(name, str) else ""


def _image_intrinsics(ctx: _Context) -> List[IntrinsicSite]:
    """Privileged-instruction intrinsics (``wrmsr``, ``out``, CR writes ...) in every
    function of the view, so instructions outside the analysed handler graphs are
    reported too.  MLIL statements are only inspected, never converted."""
    sites: List[IntrinsicSite] = []
    budget = _INTRINSIC_SCAN_INSTRUCTIONS
    funcs = _all_functions(ctx.bv, _INTRINSIC_SCAN_FUNCTIONS + 1)
    if len(funcs) > _INTRINSIC_SCAN_FUNCTIONS:
        ctx.notes.append(f"The privileged-instruction scan covered only the first {_INTRINSIC_SCAN_FUNCTIONS} "
                         f"functions of the view.")
        funcs = funcs[:_INTRINSIC_SCAN_FUNCTIONS]
    for func in funcs:
        ctx.check()
        try:
            il = func.mlil
            instructions = il.instructions if il is not None else ()
        except Exception:
            continue
        name = _function_name(func)
        try:
            for instr in instructions:
                budget -= 1
                if budget < 0:
                    ctx.notes.append(f"The privileged-instruction scan stopped after {_INTRINSIC_SCAN_INSTRUCTIONS} "
                                     f"IL instructions; later functions were not scanned.")
                    return sites
                if _op_name(instr) not in ("INTRINSIC", "INTRINSIC_SSA"):
                    continue
                intrinsic = _intrinsic_name(instr)
                if classify_intrinsic(intrinsic) is not None and len(sites) < _MAX_INTRINSIC_SITES:
                    sites.append(IntrinsicSite(_int(_attr(instr, "address", 0)), intrinsic, name[:256]))
        except Exception as exc:  # IL iteration of one function failed: skip it
            _log("debug", f"intrinsic scan of 0x{_int(_attr(func, 'start', 0)):x} stopped: {exc!r}")
    return sites


def _pe_header(bv: Any, image_base: int) -> Any:
    try:
        return parse_pe_header(_read(bv, image_base, 0x1000))
    except ParseError:
        return None


def analyze_view(
    bv: Any,
    options: Optional[AnalysisOptions] = None,
    *,
    progress: Optional[ProgressFn] = None,
    cancelled: Optional[CancelFn] = None,
) -> TriageReport:
    """Run the whole triage on ``bv``.

    The view is not modified, except that a function is created at a handler
    address that has none (and skipped analysis is re-enabled for a handler) when
    ``options.create_missing_functions`` is set.
    """
    options = options or AnalysisOptions()
    pointer_size = view_pointer_size(bv)
    ctx = _Context(bv, options, ILConverter(bv, options.max_il_nodes), pointer_size, progress, cancelled)
    image_base = view_image_base(bv)
    ctx.check("collecting imports")
    imports = collect_imports(bv)
    ctx.guards = _guard_addresses(bv)
    header = _pe_header(bv, image_base)

    # WDM dispatch table from DriverEntry and the functions it hands the DRIVER_OBJECT to.
    ctx.check("recovering dispatch routines")
    entries = find_entry_functions(bv)
    if not entries:
        ctx.notes.append("No entry function or DriverEntry symbol found.")
    stores: List[DriverObjectStore] = []
    for func in entries:
        if (_int(_attr(func, "start", 0)), 0) in ctx.expanded:
            continue  # already reached from an earlier entry (e.g. GsDriverEntry -> DriverEntry)
        stores.extend(_expand_stores(ctx, func, 0, 0, set()))
    dispatch: DispatchTable = build_dispatch_table(stores, pointer_size)
    if dispatch.fast_io_dispatch is not None or ctx.fast_io_fields:
        fast = _fast_io_device_control(ctx, dispatch)
        if fast is not None:
            dispatch = replace(dispatch, fast_io_device_control=fast)
        elif dispatch.fast_io_dispatch is not None:
            ctx.notes.append(f"FastIoDispatch is set (0x{dispatch.fast_io_dispatch:x}) but its FastIoDeviceControl "
                             f"member could not be resolved.")

    # KMDF binding, function-table calls and registered callbacks.
    ctx.check("looking for KMDF bindings")
    wdf_hit = find_wdf_bind_info(bv, pointer_size, image_base, check=ctx.check)
    wdf = wdf_hit[1] if wdf_hit else None
    ctx.wdf = wdf
    callbacks: List[CallbackEntry] = []
    wdf_calls: List[WdfCallSite] = []
    dispatch_types: Set[int] = set()
    if wdf is not None:
        ctx.check("resolving KMDF calls")
        users = _functions_referencing(bv, wdf.func_table_va, options.max_functions)
        if not users:
            users = _all_functions(bv, options.max_functions)
        if len(users) >= options.max_functions:
            ctx.budget_hit = True
        for func in users:
            ctx.check()
            ir = ctx.converter.mlil_function(func)
            if ir is None:
                continue
            start = _int(_attr(func, "start", 0))
            calls = ctx.wdf_calls(ir)
            wdf_calls.extend(WdfCallSite(c.address, c.index, c.name, start) for c in calls)
            hits = resolve_wdf_callbacks(ir, calls, pointer_size, lambda a: _read_pointer(bv, a, pointer_size))
            if getattr(hits, "truncated", False):
                ctx.warn(f"KMDF config tracking in the function at 0x{start:x} reached its cap of tracked global "
                         f"addresses; callbacks in static configs that are not tracked are not reported.")
            for hit in hits:
                callbacks.append(CallbackEntry(hit.name, hit.target, hit.source, hit.call_address, hit.major))
            dispatch_types.update(wdf_request_dispatch_types(ir, calls))
    elif "WdfVersionBind" in imports:
        ctx.notes.append("WdfVersionBind is imported but no WDF_BIND_INFO referencing L\"KmdfLibrary\" was found.")
    for request_type in sorted(dispatch_types & set(WDF_REQUEST_TYPE_NAMES)):
        ctx.notes.append(f"{WDF_REQUEST_TYPE_NAMES[request_type]} requests are routed to a queue with "
                         f"WdfDeviceConfigureRequestDispatching; EvtIoDefault callbacks are analysed as IOCTL handlers.")

    # Control-code handlers: WDM majors 13/14/15, FastIoDeviceControl and KMDF callbacks.
    ctx.check("extracting IOCTL codes")
    runs: List[_HandlerRun] = []
    analysed: Dict[Tuple[int, str, Tuple[Tuple[int, Label], ...]], _HandlerRun] = {}
    specs = _handler_specs(dispatch, callbacks, dispatch_types)
    # one undo group for every created or re-enabled handler: the IOCTL handlers and every dispatch routine
    _prepare_handlers(ctx, [spec.address for spec in specs] + [entry.handler for entry in dispatch.entries])
    for position, spec in enumerate(specs, 1):
        key = (spec.address, spec.framework, spec.seeds)
        if key in analysed:  # one routine serving several majors is analysed once
            done = analysed[key]
            runs.append(_HandlerRun(spec, done.name, done.facts, [replace(s, major=spec.major) for s in done.sites],
                                    done.mode, done.method_unchecked))
            continue
        analysed[key] = run = _analyze_spec(ctx, spec, position, len(specs))
        runs.append(run)
    for address in list(ctx.prepared):  # dispatch routines that are not IOCTL handlers: record their outcome
        _ensure_function(ctx, address)
    # One handler per routine: findings and tags point at the routine that shows the problem
    # (risk pools the mitigations of the routines serving the same major).
    handlers: List[HandlerInfo] = []
    handler_codes: Dict[int, Set[int]] = {}
    sites: List[IoctlSite] = []
    modes: Set[str] = set()
    method_unchecked = False
    for run in sorted(runs, key=lambda r: (r.spec.major, r.spec.framework, r.spec.address)):
        handlers.append(HandlerInfo(run.spec.major, run.spec.address,
                                    _handler_label(run.name, run.spec.role)[:_MAX_REPORT_NAME],
                                    run.facts, run.spec.framework))
        sites.extend(run.sites)
        handler_codes.setdefault(run.spec.address, set()).update(s.code for s in run.sites)
        if run.mode:
            modes.add(run.mode)
        method_unchecked = method_unchecked or run.method_unchecked
    code_majors: Dict[int, Set[int]] = {}
    for site in sites:
        if site.major is not None:
            code_majors.setdefault(site.code, set()).add(site.major)
    preference = {IRP_MJ_DEVICE_CONTROL: 0, 0x0D: 1, IRP_MJ_INTERNAL_DEVICE_CONTROL: 2}
    unique_sites: Dict[Tuple[int, int, str], IoctlSite] = {}
    for site in sites:  # one site per location; it names the most exposed major that reaches it
        key = (site.code, site.address, site.context)
        kept = unique_sites.get(key)
        if kept is None or preference.get(site.major, 9) < preference.get(kept.major, 9):
            unique_sites[key] = site
    ordered_sites = tuple(unique_sites[key] for key in sorted(unique_sites))
    if "heuristic" in modes:
        ctx.notes.append("No IoControlCode data flow was found in at least one handler; its IOCTL codes are "
                         "IOCTL-shaped constants (heuristic) and may include unrelated values.")
    branches: Dict[int, BranchFacts] = {}
    for site in ordered_sites:
        if site.branch is not None:
            branches.setdefault(site.code, site.branch)

    # Device objects, links and security descriptors.
    ctx.check("checking device exposure")
    roots = [_int(_attr(f, "start", 0)) for f in entries]
    if dispatch.add_device is not None:
        roots.append(dispatch.add_device)
    roots.extend(cb.target for cb in callbacks if cb.name == "EvtDriverDeviceAdd")
    exposure, init_texts = _exposure(ctx, roots, "kmdf" if wdf is not None else "wdm")
    runtime = _runtime_routines(ctx, init_texts, imports)
    probes_outside = _probes_outside_try(ctx, handlers, image_base, header)
    ctx.check("scanning the image for privileged instructions")
    image_intrinsics = _image_intrinsics(ctx)

    infos: List[IOCTLInfo] = [decode_ioctl(code) for code in sorted({s.code for s in ordered_sites})]
    ctx.check("assessing risk")
    risk = assess_risk(infos, {h.major: [x for x in handlers if x.major == h.major] for h in handlers},
                       imports=imports, code_majors=code_majors, handler_codes=handler_codes, branches=branches,
                       exposure=exposure, method_unchecked=method_unchecked, runtime_routines=runtime,
                       probes_outside_try=probes_outside, image_intrinsics=image_intrinsics)

    for marker, text in _FRAMEWORK_NOTES:
        if marker in imports:
            ctx.notes.append(text)
    verdict = detect_driver_model(has_dispatch=not dispatch.is_empty, has_wdf=wdf is not None, imports=imports,
                                  native_subsystem=None if header is None else header.is_native)
    model = verdict.model
    if model == "unknown":
        subsystem = header.subsystem_name if header is not None else "unknown"
        ctx.notes.insert(0, f"Not recognised as a kernel driver: no dispatch store, no KMDF binding, no kernel-only "
                            f"import and PE subsystem {subsystem}.")
    view_name = ""
    file_meta = _attr(bv, "file")
    if file_meta is not None:
        raw_name = _attr(file_meta, "filename", "")
        if isinstance(raw_name, str):
            view_name = raw_name.replace("\\", "/").rsplit("/", 1)[-1]
    if ctx.budget_hit:
        ctx.notes.append(f"Function budget of {options.max_functions} reached; results may be incomplete.")
    # Keep to the limits of a stored report (TriageReport.from_dict), so Show/Export can read it back.
    entry_points = tuple(_int(_attr(f, "start", 0)) for f in entries)
    if len(entry_points) > _MAX_REPORT_ENTRY_POINTS:
        ctx.notes.append(f"Only the first {_MAX_REPORT_ENTRY_POINTS} of {len(entry_points)} entry points are listed.")
        entry_points = entry_points[:_MAX_REPORT_ENTRY_POINTS]
    report_handlers = tuple(sorted(handlers, key=lambda h: (h.major, h.framework, h.address)))
    if len(report_handlers) > _MAX_REPORT_HANDLERS:
        ctx.notes.append(f"Only the first {_MAX_REPORT_HANDLERS} of {len(report_handlers)} control-code handlers are "
                         f"listed (all of them were assessed).")
        report_handlers = report_handlers[:_MAX_REPORT_HANDLERS]
    if len(ordered_sites) > MAX_ITEMS:
        ctx.notes.append(f"Only the first {MAX_ITEMS} of {len(ordered_sites)} IOCTL sites are listed (all of them were "
                         f"assessed).")
        ordered_sites = ordered_sites[:MAX_ITEMS]
    report = TriageReport(
        driver_model=model,
        pointer_size=pointer_size,
        image_base=image_base,
        view_name=view_name[-512:],
        entry_points=entry_points,
        dispatch=dispatch,
        wdf=wdf,
        wdf_bind_info_address=wdf_hit[0] if wdf_hit else None,
        callbacks=tuple(sorted(set(callbacks), key=lambda c: (c.call_address, c.name, c.target))),
        wdf_calls=tuple(sorted(set(wdf_calls), key=lambda c: (c.address, c.index))),
        ioctls=ordered_sites,
        handlers=report_handlers,
        risk=risk,
        notes=merge_notes(ctx.notes),
        exposure=exposure,
        ioctl_mode="dataflow" if modes == {"dataflow"} else ("heuristic" if modes else ""),
        options=options.report_items(),
        applied=AppliedChanges(functions_created=tuple(ctx.created)) if ctx.created else None,
        subsystem="" if header is None else header.subsystem_name,
    )
    if report.nothing_recovered:
        report = replace(report, risk=RiskReport(risk.findings, risk.score, LEVEL_NOT_ASSESSED))
    return report


# --------------------------------------------------------------- applying results


@dataclass
class ApplyResult:
    renamed: List[Tuple[int, str]] = field(default_factory=list)
    comments: int = 0
    highlights: int = 0
    symbols: int = 0
    types_defined: bool = False
    errors: List[str] = field(default_factory=list)
    tags: int = 0
    prototypes: int = 0
    enum_displays: int = 0
    removed: int = 0
    function_comments: int = 0
    old_names: Dict[int, str] = field(default_factory=dict)

    def to_changes(self, created: Sequence[int] = ()) -> AppliedChanges:
        return AppliedChanges(
            renamed=tuple((a, self.old_names.get(a, ""), n) for a, n in self.renamed),
            comments=self.comments + self.function_comments, highlights=self.highlights, tags=self.tags,
            symbols=self.symbols, types_defined=self.types_defined, prototypes=self.prototypes,
            enum_displays=self.enum_displays, removed=self.removed, functions_created=tuple(created),
            errors=tuple(e[:1024] for e in self.errors[:256]),
        )


@contextlib.contextmanager
def _undo_scope(bv: Any) -> Iterator[None]:
    transaction = _attr(bv, "undoable_transaction")
    manager = None
    if callable(transaction):
        try:
            manager = transaction()
        except Exception:
            manager = None
    if manager is not None and hasattr(manager, "__enter__"):
        with manager:
            yield
        return
    begin = _attr(bv, "begin_undo_actions")
    commit = _attr(bv, "commit_undo_actions")
    state = None
    if callable(begin):
        try:
            state = begin()
        except Exception:
            state = None
    try:
        yield
    finally:
        if callable(commit):
            try:
                if state is None:
                    commit()
                else:
                    commit(state)
            except Exception:
                pass


def _is_default_named(func: Any) -> bool:
    """``True`` for the default ``sub_<address>`` name (names from PDBs or exports are kept)."""
    name = _function_name(func)
    start = _int(_attr(func, "start", 0))
    return not name or name in (f"sub_{start:x}", f"sub_{start:X}", f"j_sub_{start:x}")


def _is_auto_named(func: Any) -> bool:
    """Auto symbol (default, PDB or export name) as opposed to a name the user set."""
    symbol = _attr(func, "symbol")
    if symbol is not None and _attr(symbol, "auto") is True:
        return True
    return _is_default_named(func)


def _name_taken(bv: Any, name: str, address: int) -> bool:
    try:
        for symbol in bv.get_symbols_by_name(name):
            if _int(_attr(symbol, "address", -1)) != address:
                return True
    except Exception:
        return False
    return False


def _planned_names(report: TriageReport) -> Dict[int, str]:
    plan: Dict[int, str] = {}
    fill = set(report.dispatch.fill_handlers())
    for handler, majors in report.dispatch.handlers_by_address().items():
        plan[handler] = suggest_handler_name(majors, via_fill=handler in fill)
    for value, name in ((report.dispatch.unload, "DriverUnload"), (report.dispatch.add_device, "AddDevice"),
                        (report.dispatch.start_io, "DriverStartIo"),
                        (report.dispatch.fast_io_device_control, "FastIoDeviceControl")):
        if value is not None:
            plan.setdefault(value, name)
    for cb in sorted(report.callbacks, key=lambda c: (c.name, c.target)):
        plan.setdefault(cb.target, cb.name)
    # Per-IOCTL sub-handlers: a callee reached for exactly one code
    callee_codes: Dict[int, Set[int]] = {}
    for site in report.ioctls:
        if site.callee is not None and site.callee not in plan:
            callee_codes.setdefault(site.callee, set()).add(site.code)
    for callee, codes in sorted(callee_codes.items()):
        if len(codes) == 1:
            plan.setdefault(callee, f"Ioctl_{next(iter(codes)):08X}")
    return plan


def _role_text(report: TriageReport, address: int, name: str) -> str:
    majors = report.dispatch.handlers_by_address().get(address)
    if majors:
        return "Driver Triage: dispatch routine for " + ", ".join(MAJOR_FUNCTION_TABLE[m] for m in majors)
    if name.startswith("Ioctl_"):
        return f"Driver Triage: handles IOCTL 0x{name[6:]}"
    return f"Driver Triage: {name}"


def _containing_function(bv: Any, address: int, hint: int = 0) -> Any:
    """The function whose basic blocks hold ``address`` (the ``hint`` function when it is one
    of them), or ``None`` for an address outside every function, such as a data-table entry,
    so that the caller annotates the view (a data comment or data tag) instead."""
    if hint:
        func = _get_function_at(bv, hint)
        if func is not None and _safe_contains(func, address):
            return func
    try:
        funcs = bv.get_functions_containing(address)
    except Exception:
        funcs = None
    if funcs:
        # shared/overlapping code: prefer the function whose entry is closest before the address
        return max(funcs, key=lambda f: _int(_attr(f, "start", 0)))
    return None


def _safe_contains(func: Any, address: int) -> bool:
    """``address in func`` (``Function.__contains__``: one of its basic blocks holds the address)."""
    try:
        return bool(address in func)
    except Exception:
        return False


def _comment_target(bv: Any, address: int, hint: int) -> Tuple[Any, int]:
    func = _containing_function(bv, address, hint)
    if func is not None and callable(_attr(func, "set_comment_at")):
        return func, _int(_attr(func, "start", 0))
    return bv, 0


def _add_comment(bv: Any, address: int, text: str, hint: int = 0) -> Tuple[bool, int]:
    target, start = _comment_target(bv, address, hint)
    try:
        existing = target.get_comment_at(address) or ""
    except Exception:
        existing = ""
    if not isinstance(existing, str):
        existing = ""
    if text in existing.splitlines():
        return False, start
    target.set_comment_at(address, f"{existing}\n{text}" if existing else text)
    return True, start


def _remove_comment_line(bv: Any, address: int, start: int, text: str) -> bool:
    target = _get_function_at(bv, start) if start else bv
    if target is None:
        target = bv
    try:
        existing = target.get_comment_at(address) or ""
    except Exception:
        return False
    if not isinstance(existing, str):
        return False
    lines = existing.splitlines()
    if text not in lines:
        return False
    remaining = [line for line in lines if line != text]
    target.set_comment_at(address, "\n".join(remaining))
    return True


def _highlight(bv: Any, address: int, hint: int) -> Tuple[Optional[bool], int]:
    """Highlight ``address`` red: ``(True, start)`` when added, ``(False, start)`` when it
    already was, ``(None, 0)`` when impossible."""
    func = _containing_function(bv, address, hint)
    if func is None:
        return None, 0
    colors = _attr(binaryninja, "HighlightStandardColor")
    red = _attr(colors, "RedHighlightColor")
    if red is None:
        return None, 0
    start = _int(_attr(func, "start", 0))
    getter = _attr(func, "get_instr_highlight")
    if callable(getter):
        try:
            current = getter(address)
            if _attr(current, "color", current) == red:
                return False, start
        except Exception:
            pass
    func.set_user_instr_highlight(address, red)
    return True, start


def _clear_highlight(bv: Any, address: int, start: int) -> bool:
    func = _get_function_at(bv, start)
    colors = _attr(binaryninja, "HighlightStandardColor")
    red = _attr(colors, "RedHighlightColor")
    none = _attr(colors, "NoHighlightColor")
    if func is None or none is None:
        return False
    getter = _attr(func, "get_instr_highlight")
    if callable(getter):
        try:
            current = getter(address)
            color = _attr(current, "color", current)
            if color is not None and red is not None and color != red:
                return False  # the user changed it since
        except Exception:
            pass
    func.set_user_instr_highlight(address, none)
    return True


def _ensure_tag_types(bv: Any) -> bool:
    getter, creator = _attr(bv, "get_tag_type"), _attr(bv, "create_tag_type")
    if not callable(getter) or not callable(creator):
        return False
    for name, icon in _TAG_ICONS.items():
        try:
            if getter(name) is None:
                creator(name, icon)
        except Exception:
            return False
    return True


def _add_tag(bv: Any, address: int, hint: int, tag_type: str, text: str
             ) -> Optional[Tuple[Tuple[int, int, str, str], bool]]:
    """Tag ``address`` (a function tag at a function start); returns the placement and
    whether a new tag was added, or ``None`` when tagging failed."""
    func = _containing_function(bv, address, hint)
    try:
        if func is not None and callable(_attr(func, "add_tag")):
            start = _int(_attr(func, "start", 0))
            if address == start:
                existing = [t for t in _safe_call(func, "get_function_tags", False, tag_type)
                            if _tag_matches(t, tag_type, text)]
                if not existing:
                    func.add_tag(tag_type, text)
                return (address, start, tag_type, "function"), not existing
            existing = [t for t in _safe_call(func, "get_tags_at", address) if _tag_matches(t, tag_type, text)]
            if not existing:
                func.add_tag(tag_type, text, address)
            return (address, start, tag_type, "address"), not existing
        existing = [t for t in _safe_call(bv, "get_tags_at", address) if _tag_matches(t, tag_type, text)]
        if not existing:
            bv.add_tag(address, tag_type, text, True)
        return (address, 0, tag_type, "data"), not existing
    except Exception:
        return None


def _safe_call(obj: Any, name: str, *args: Any) -> List[Any]:
    method = _attr(obj, name)
    if not callable(method):
        return []
    try:
        return list(method(*args) or [])
    except Exception:
        return []


def _tag_matches(tag: Any, tag_type: str, text: str) -> bool:
    kind = _attr(_attr(tag, "type"), "name", _attr(tag, "type"))
    return str(kind) == tag_type and str(_attr(tag, "data", "")) == text


def _remove_tag(bv: Any, address: int, start: int, tag_type: str, kind: str) -> bool:
    try:
        if kind == "data":
            bv.remove_user_data_tags_of_type(address, tag_type)
            return True
        func = _get_function_at(bv, start)
        if func is None:
            return False
        if kind == "function":
            func.remove_user_function_tags_of_type(tag_type)
        else:
            func.remove_user_address_tags_of_type(address, tag_type)
        return True
    except Exception:
        return False


def _prune_tags(bv: Any, address: int, start: int, tag_type: str, kind: str, keep: Set[str]) -> int:
    """Remove the ``tag_type`` tags of one placement whose text is not in ``keep`` (a finding
    or IOCTL label the current run no longer reports); returns how many were removed."""
    removed = 0
    try:
        if kind == "data":
            owner = bv
            tags = _safe_call(bv, "get_tags_at", address)
        else:
            owner = _get_function_at(bv, start)
            if owner is None:
                return 0
            if kind == "function":
                tags = _safe_call(owner, "get_function_tags", False, tag_type)
            else:
                tags = _safe_call(owner, "get_tags_at", address)
        for tag in tags:
            kind_name = _attr(_attr(tag, "type"), "name", _attr(tag, "type"))
            if str(kind_name) != tag_type or str(_attr(tag, "data", "")) in keep:
                continue
            if kind == "data":
                owner.remove_user_data_tag(address, tag)
            elif kind == "function":
                owner.remove_user_function_tag(tag)
            else:
                owner.remove_user_address_tag(address, tag)
            removed += 1
    except Exception:
        pass
    return removed


def _type_available(bv: Any, name: str) -> bool:
    for getter in ("get_type_by_name", "import_library_type"):
        method = _attr(bv, getter)
        if callable(method):
            try:
                if method(name) is not None:
                    return True
            except Exception:
                continue
    return False


def _apply_prototype(bv: Any, func: Any, role: str, pointer_size: int, cache: Dict[str, bool]) -> bool:
    if _attr(func, "has_user_type") is True:
        return False  # the user (or a type library) already typed it
    name = _function_name(func)
    if not name.isidentifier():
        name = f"sub_{_int(_attr(func, 'start', 0)):x}"

    def available(type_name: str) -> bool:
        if type_name not in cache:
            cache[type_name] = _type_available(bv, type_name)
        return cache[type_name]

    for type_name in required_types(role):
        available(type_name)
    text = prototype_text(role, name, available=available, pointer_size=pointer_size)
    parsed, _ = bv.parse_type_string(text)
    setter = _attr(func, "set_user_type")
    if callable(setter):
        setter(parsed)
    else:
        func.type = parsed
    return True


def _enum_definition(codes: Sequence[int]) -> str:
    members = []
    used: Set[str] = set()
    for code in codes:
        name = ioctl_symbol(code)
        if name in used:
            name = f"{name}_{code:08X}"
        used.add(name)
        members.append(f"    {name} = 0x{code:08X}")
    return f"enum {ENUM_NAME}\n{{\n" + ",\n".join(members) + "\n};"


def _parse_named_type(bv: Any, source: str, name: str) -> Any:
    """Parse a C definition and return the type called ``name`` (multi-type parser first)."""
    parse_many = _attr(bv, "parse_types_from_string")
    if callable(parse_many):
        parsed = parse_many(source)
        for type_name, type_obj in dict(_attr(parsed, "types", {}) or {}).items():
            if str(type_name) == name:
                return type_obj
    parsed_type, _ = bv.parse_type_string(source)
    return parsed_type


def _token_operand(bv: Any, func: Any, address: int, code: int) -> Optional[Tuple[int, int]]:
    """``(token value, operand index)`` of the integer token equal to ``code`` at ``address``."""
    arch = _attr(func, "arch") or _attr(bv, "arch")
    if arch is None:
        return None
    try:
        decoded = arch.get_instruction_text(_read(bv, address, 16), address)
    except Exception:
        return None
    tokens = decoded[0] if isinstance(decoded, tuple) else decoded
    operand = 0
    for token in list(tokens or [])[:256]:
        kind = str(_attr(_attr(token, "type"), "name", _attr(token, "type"))).rsplit(".", 1)[-1]
        if kind == "OperandSeparatorToken":
            operand += 1
        elif kind in ("IntegerToken", "PossibleAddressToken"):
            value = _attr(token, "value")
            if normalize_constant(value, 0) == code:
                return value, operand
    return None


def _apply_enum(bv: Any, report: TriageReport, result: ApplyResult) -> List[Tuple[int, int, int, int]]:
    sites = [s for s in report.ioctls if s.context in ("cmp", "case") and s.address][:_MAX_SITES_ANNOTATED]
    if not sites:
        return []
    display = _attr(_attr(binaryninja, "IntegerDisplayType"), "EnumerationDisplayType")
    if display is None:
        return []
    applied: List[Tuple[int, int, int, int]] = []
    try:
        enum_type = _parse_named_type(bv, _enum_definition(sorted({s.code for s in report.ioctls})), ENUM_NAME)
        bv.define_user_type(ENUM_NAME, enum_type)
        type_id = None
        getter = _attr(bv, "get_type_id")
        if callable(getter):
            type_id = getter(ENUM_NAME)
    except Exception as exc:
        result.errors.append(f"could not define {ENUM_NAME}: {exc!r}")
        return []
    for site in sites:
        func = _containing_function(bv, site.address, site.function)
        if func is None or not callable(_attr(func, "set_int_display_type")):
            continue
        found = _token_operand(bv, func, site.address, site.code)
        if found is None:
            continue
        value, operand = found
        entry = (site.address, _int(_attr(func, "start", 0)), value & 0xFFFFFFFFFFFFFFFF, operand)
        getter = _attr(func, "get_int_display_type")
        try:
            if callable(getter) and getter(site.address, value, operand) == display:
                applied.append(entry)  # already shown with the enum
                continue
            func.set_int_display_type(site.address, value, operand, display, enum_display_typeid=type_id)
            applied.append(entry)
            result.enum_displays += 1
        except Exception as exc:
            result.errors.append(f"enum display 0x{site.address:x}: {exc!r}")
    return applied


def _define_wdf(bv: Any, report: TriageReport, options: AnalysisOptions, result: ApplyResult) -> None:
    info = report.wdf
    if info is None:
        return
    if options.annotate:
        name = info.functions_symbol_name
        try:
            existing = bv.get_symbol_at(info.func_table_va)
        except Exception:
            existing = None
        if existing is None or _attr(existing, "auto") is True:
            try:
                bv.define_user_symbol(binaryninja.Symbol(binaryninja.SymbolType.DataSymbol, info.func_table_va, name))
                result.symbols += 1
            except Exception as exc:
                result.errors.append(f"could not name {name}: {exc!r}")
    if not options.define_wdf_types:
        return
    count = max(1, info.usable_function_count)
    member_types: Dict[str, str] = {}
    if _type_available(bv, wdf_pfn_type_name("WdfDriverCreate")):
        for index in range(count):
            fn_name = WDF_FUNCTION_TABLE.get(index)
            if fn_name and _type_available(bv, wdf_pfn_type_name(fn_name)):
                member_types[fn_name] = wdf_pfn_type_name(fn_name)
    source = wdf_functions_struct_definition(count, _WDF_STRUCT_NAME, member_types)
    try:
        struct_type = _parse_named_type(bv, source, _WDF_STRUCT_NAME)
        bv.define_user_type(_WDF_STRUCT_NAME, struct_type)
        pointer_type, _ = bv.parse_type_string(f"struct {_WDF_STRUCT_NAME}*")
        bv.define_user_data_var(info.func_table_va, pointer_type)
        result.types_defined = True
    except Exception as exc:
        result.errors.append(f"could not define {_WDF_STRUCT_NAME} type: {exc!r}")


def _load_log(bv: Any) -> AnnotationLog:
    try:
        raw = bv.query_metadata(ANNOTATIONS_KEY)
    except Exception:
        return AnnotationLog()
    try:
        return AnnotationLog.from_json(raw)
    except ParseError as exc:
        _log("warn", f"stored annotation log is unreadable: {exc}")
        return AnnotationLog()


def _store_log(bv: Any, log: AnnotationLog) -> None:
    """Store ``log``, unless the stored one was written by a newer Driver Triage: overwriting it
    would leave that release's annotations untracked (Remove Annotations could not delete them)."""
    try:
        raw = bv.query_metadata(ANNOTATIONS_KEY)
    except Exception:
        raw = None
    if raw is not None:
        try:
            AnnotationLog.from_json(raw)
        except NewerLogError:
            _log("warn", "annotation log written by a newer Driver Triage; not overwritten")
            return
        except ParseError:
            pass  # corrupt: replaced by the current log
    try:
        bv.store_metadata(ANNOTATIONS_KEY, log.to_json())
    except Exception as exc:
        _log("warn", f"could not store the annotation log: {exc!r}")


def _finding_tag_text(finding: Any) -> str:
    return f"[{finding.severity.upper()}] {finding.title}"[:512]


def apply_report(bv: Any, report: TriageReport, options: Optional[AnalysisOptions] = None, *,
                 progress: Optional[ProgressFn] = None) -> ApplyResult:
    """Write names, prototypes, comments, highlights, tags, enum displays, symbols
    and types for ``report`` into ``bv`` (one undo action).

    Only default-named (``sub_*``) functions are renamed; a meaningful name from
    a PDB or an export is kept and the role is added as a function comment.
    Existing comments are extended, never replaced, and re-applying the same
    report adds nothing new.  Comments, highlights, tags and enum displays that an
    earlier run added and that no longer apply are removed when
    ``options.remove_stale_annotations`` is set.  ``progress`` is told each phase.
    """
    options = options or AnalysisOptions()
    result = ApplyResult()

    def phase(message: str) -> None:
        if progress is not None:
            try:
                progress(message)
            except Exception:
                pass

    previous = _load_log(bv)
    comments_log: List[Tuple[int, int, str]] = []
    highlights_log: List[Tuple[int, int]] = []
    tags_log: List[Tuple[int, int, str, str]] = []
    tag_texts: Dict[Tuple[int, int, str, str], Set[str]] = {}
    renames_log: List[Tuple[int, str]] = list(previous.renames)
    enums_log: List[Tuple[int, int, int, int]] = []
    function_comments_log: List[Tuple[int, str]] = []
    with _undo_scope(bv):
        plan = sorted(_planned_names(report).items())
        if options.rename_handlers:
            phase("renaming handlers")
            for address, base_name in plan:
                func = _get_function_at(bv, address)
                if func is None:
                    continue
                if not _is_default_named(func):
                    if _is_auto_named(func) and options.annotate:  # PDB/export name: keep it, record the role
                        line = _role_text(report, address, base_name)
                        existing = _attr(func, "comment") or ""
                        if isinstance(existing, str) and line not in existing.splitlines():
                            try:
                                func.comment = f"{existing}\n{line}" if existing else line
                                result.function_comments += 1
                            except Exception as exc:
                                result.errors.append(f"function comment 0x{address:x}: {exc!r}")
                        function_comments_log.append((address, line))
                    continue
                name = base_name if not _name_taken(bv, base_name, address) else f"{base_name}_{address:x}"
                old = _function_name(func)
                try:
                    func.name = name
                    result.renamed.append((address, name))
                    result.old_names[address] = old
                    renames_log.append((address, name))
                except Exception as exc:
                    result.errors.append(f"rename 0x{address:x}: {exc!r}")
        if options.apply_prototypes:
            phase("applying prototypes")
            cache: Dict[str, bool] = {}
            roles = {address: role_for_name(name) for address, name in plan}
            if report.driver_model != "unknown":  # never give a user-mode entry point a DriverEntry prototype
                for entry in report.entry_points:
                    roles.setdefault(entry, "DRIVER_INITIALIZE")
            for address, role in sorted(roles.items()):
                func = _get_function_at(bv, address)
                if func is None or role is None:
                    continue
                try:
                    if _apply_prototype(bv, func, role, report.pointer_size, cache):
                        result.prototypes += 1
                except Exception as exc:
                    result.errors.append(f"prototype 0x{address:x}: {exc!r}")
        if options.annotate:
            phase("adding comments")
            notes: List[Tuple[int, str, int]] = []
            for entry in report.dispatch.entries:
                if entry.store_address:
                    suffix = " (fill loop over every MajorFunction slot)" if entry.via_fill else ""
                    notes.append((entry.store_address,
                                  f"DriverObject->MajorFunction[{entry.name}] = 0x{entry.handler:x}{suffix}", 0))
            for site in sorted(report.ioctls, key=lambda s: (s.address, s.code))[:_MAX_SITES_ANNOTATED]:
                if site.address:
                    notes.append((site.address, f"IOCTL {decode_ioctl(site.code).label()}", site.function))
            call_functions = {call.address: call.function for call in report.wdf_calls}
            for call in report.wdf_calls[:_MAX_SITES_ANNOTATED * 5]:
                notes.append((call.address, f"KMDF: {call.name}", call.function))
            for cb in report.callbacks:
                notes.append((cb.call_address, f"{cb.name} = 0x{cb.target:x}", call_functions.get(cb.call_address, 0)))
            for address, text, hint in notes:
                try:
                    added, start = _add_comment(bv, address, text, hint)
                    comments_log.append((address, start, text))
                    if added:
                        result.comments += 1
                except Exception as exc:
                    result.errors.append(f"comment 0x{address:x}: {exc!r}")
        if options.highlight:
            phase("highlighting METHOD_NEITHER sites")
            for site in report.ioctls[:_MAX_SITES_ANNOTATED]:
                if site.address and decode_ioctl(site.code).is_method_neither:
                    try:
                        done, start = _highlight(bv, site.address, site.function)
                        if done or (done is False and (site.address, start) in previous.highlights):
                            highlights_log.append((site.address, start))  # ours (a user's red highlight is not)
                        if done:
                            result.highlights += 1
                    except Exception as exc:
                        result.errors.append(f"highlight 0x{site.address:x}: {exc!r}")
        if options.add_tags and _ensure_tag_types(bv):
            phase("adding tags")
            wanted: List[Tuple[int, int, str, str]] = []
            for handler in report.handlers:
                where = MAJOR_FUNCTION_TABLE.get(handler.major, "") if handler.framework != "fastio" else "fast I/O"
                wanted.append((handler.address, handler.address, TAG_TYPE, f"Handler: {where} ({handler.framework})"))
            for site in report.ioctls[:_MAX_TAGS]:
                if site.address:
                    wanted.append((site.address, site.function, TAG_TYPE, f"IOCTL {decode_ioctl(site.code).label()}"))
            for finding in report.risk.findings:
                if finding.address is not None and finding.severity != "info":
                    wanted.append((finding.address, 0, TAG_TYPE_RISK, _finding_tag_text(finding)))
            for address, hint, tag_type, text in wanted[:_MAX_TAGS]:
                outcome = _add_tag(bv, address, hint, tag_type, text)
                if outcome is None:
                    result.errors.append(f"tag 0x{address:x}: could not add")
                    continue
                placed, added = outcome
                if placed not in tags_log:
                    tags_log.append(placed)
                tag_texts.setdefault(placed, set()).add(text)
                if added:
                    result.tags += 1
        if options.apply_ioctl_enum:
            phase("applying the IOCTL enum display")
            enums_log.extend(_apply_enum(bv, report, result))
        phase("defining KMDF types")
        _define_wdf(bv, report, options, result)
        if options.remove_stale_annotations and not previous.is_empty:
            phase("removing stale annotations")
            result.removed += _remove_stale(bv, previous, comments_log, highlights_log, tags_log, enums_log,
                                            previous.manual_comments, tag_texts)
    # 'Comment IOCTL Constants Here' may have stored a line since the log was loaded: keep it too
    latest = _load_log(bv)
    _store_log(bv, AnnotationLog(
        comments=tuple(dict.fromkeys(comments_log)), highlights=tuple(dict.fromkeys(highlights_log)),
        tags=tuple(dict.fromkeys(tags_log)), renames=tuple(dict.fromkeys(renames_log)),
        enums=tuple(dict.fromkeys(enums_log)),
        function_comments=tuple(dict.fromkeys(list(previous.function_comments) + function_comments_log)),
        # requested comments are never stale
        manual_comments=tuple(dict.fromkeys(previous.manual_comments + latest.manual_comments)),
    ))
    return result


def _remove_stale(bv: Any, previous: AnnotationLog, comments: Sequence[Tuple[int, int, str]],
                  highlights: Sequence[Tuple[int, int]], tags: Sequence[Tuple[int, int, str, str]],
                  enums: Sequence[Tuple[int, int, int, int]], keep: Sequence[Tuple[int, int, str]] = (),
                  tag_texts: Optional[Mapping[Tuple[int, int, str, str], Set[str]]] = None) -> int:
    """Remove what ``previous`` added and the current run did not; comment lines in
    ``keep`` (requested by the user) are never removed. ``tag_texts`` maps each tag placement
    of the current run to the texts it wants there: at a placement both runs tagged, tags of
    that type with any other text (an outdated finding or label) are removed."""
    removed = 0
    current_comments = {(a, t) for a, _, t in comments} | {(a, t) for a, _, t in keep}
    for address, start, text in previous.comments:
        if (address, text) not in current_comments and _remove_comment_line(bv, address, start, text):
            removed += 1
    current_highlights = {a for a, _ in highlights}
    for address, start in previous.highlights:
        if address not in current_highlights and _clear_highlight(bv, address, start):
            removed += 1
    current_tags = {(a, t) for a, _, t, _ in tags}
    for address, start, tag_type, kind in previous.tags:
        if (address, tag_type) not in current_tags:
            if _remove_tag(bv, address, start, tag_type, kind):
                removed += 1
        elif tag_texts is not None and (address, start, tag_type, kind) in tag_texts:
            removed += _prune_tags(bv, address, start, tag_type, kind,
                                   tag_texts[(address, start, tag_type, kind)])
    current_enums = {(a, v) for a, _, v, _ in enums}
    for row in previous.enums:
        if (row[0], row[2]) not in current_enums and _drop_enum(bv, row):
            removed += 1
    return removed


# One removal step per annotation-log row (``True`` when something was removed).


def _drop_comment(bv: Any, row: Tuple[int, int, str]) -> bool:
    address, start, text = row
    return _remove_comment_line(bv, address, start, text)


def _drop_highlight(bv: Any, row: Tuple[int, int]) -> bool:
    address, start = row
    return _clear_highlight(bv, address, start)


def _drop_tag(bv: Any, row: Tuple[int, int, str, str]) -> bool:
    address, start, tag_type, kind = row
    return _remove_tag(bv, address, start, tag_type, kind)


def _drop_enum(bv: Any, row: Tuple[int, int, int, int]) -> bool:
    address, start, value, operand = row
    func = _get_function_at(bv, start)
    default = _attr(_attr(binaryninja, "IntegerDisplayType"), "DefaultIntegerDisplayType")
    if func is None or default is None:
        return False
    try:
        func.set_int_display_type(address, value, operand, default)
        return True
    except Exception:
        return False


def _drop_manual_comment(bv: Any, row: Tuple[int, int, str]) -> bool:
    try:
        return _drop_comment(bv, row)
    except Exception:
        return False


def _drop_function_comment(bv: Any, row: Tuple[int, str]) -> bool:
    address, text = row
    func = _get_function_at(bv, address)
    existing = _attr(func, "comment") if func is not None else None
    if not isinstance(existing, str) or text not in existing.splitlines():
        return False
    try:
        func.comment = "\n".join(line for line in existing.splitlines() if line != text)
        return True
    except Exception:
        return False


def _drop_rename(bv: Any, row: Tuple[int, str]) -> bool:
    address, name = row
    func = _get_function_at(bv, address)
    if func is None or _function_name(func) != name:
        return False  # renamed by the user since: kept
    undefine = _attr(bv, "undefine_user_symbol")
    symbol = _attr(func, "symbol")
    try:
        if callable(undefine) and symbol is not None:
            undefine(symbol)
        else:
            func.name = ""
        return True
    except Exception:
        return False


#: Annotation-log fields in removal order, with the step that removes one row.
_REMOVAL_STEPS: Tuple[Tuple[str, Callable[[Any, Any], bool]], ...] = (
    ("comments", _drop_comment), ("highlights", _drop_highlight), ("tags", _drop_tag), ("enums", _drop_enum),
    ("manual_comments", _drop_manual_comment), ("function_comments", _drop_function_comment),
    ("renames", _drop_rename),
)


def remove_annotations(bv: Any, progress: Optional[ProgressFn] = None, cancelled: Optional[CancelFn] = None) -> int:
    """Remove every comment line (including those of *Comment IOCTL Constants
    Here*), highlight, tag and enum display Driver Triage added, and restore the
    default names of functions it renamed (if the user did not rename them since).
    Applied prototypes, the ``DRIVER_TRIAGE_IOCTL`` and ``WDFFUNCTIONS`` types and the
    ``WdfFunctions_01xxx`` symbol are kept.  Returns the number of items removed
    (one undo action).

    ``progress`` and ``cancelled`` are polled every :data:`_REMOVE_POLL_ROWS` log rows.
    On cancellation the removal stops, what was done stays (one undo action) and the
    stored log keeps exactly the rows not processed yet, so a later call finishes the job."""
    log = _load_log(bv)
    if log.is_empty:
        return 0
    removed = 0
    total = sum(len(getattr(log, key)) for key, _ in _REMOVAL_STEPS)
    processed = 0
    done: Dict[str, int] = {key: 0 for key, _ in _REMOVAL_STEPS}
    stopped = False
    with _undo_scope(bv):
        for key, step in _REMOVAL_STEPS:
            for row in getattr(log, key):
                if not processed % _REMOVE_POLL_ROWS:
                    if progress is not None:
                        try:
                            progress(f"removing annotations ({processed}/{total})")
                        except Exception:
                            pass
                    if cancelled is not None and _cancel_requested(cancelled):
                        stopped = True
                        break
                if step(bv, row):
                    removed += 1
                done[key] += 1
                processed += 1
            if stopped:
                break
    if stopped:
        _store_log(bv, AnnotationLog(**{key: getattr(log, key)[done[key]:] for key, _ in _REMOVAL_STEPS}))
    else:
        _store_log(bv, AnnotationLog())
    return removed


def _cancel_requested(cancelled: CancelFn) -> bool:
    try:
        return bool(cancelled())
    except Exception:
        return False


def store_report(bv: Any, report: TriageReport) -> bool:
    """Store ``report`` in the view's metadata.  A report that could not be read back
    (``TriageReport.from_json``) is not stored; the error names the reason, and the report of an
    earlier run is removed so that it is never shown as the result of this run."""
    text = report.to_json()
    try:
        TriageReport.from_json(text)
    except ParseError as exc:
        _log("error", f"the report was not stored because it could not be read back: {exc}")
        for key in (METADATA_KEY, REPORT_PRESENT_KEY):
            try:
                bv.remove_metadata(key)
            except Exception:
                pass  # nothing stored yet, or metadata unavailable
        return False
    try:
        bv.store_metadata(METADATA_KEY, text)
        try:
            bv.store_metadata(REPORT_PRESENT_KEY, 1)
        except Exception as exc:
            _log("warn", f"could not store the report marker: {exc!r}")
        return True
    except Exception as exc:
        _log("warn", f"could not store report metadata: {exc!r}")
        return False


def load_stored_report(bv: Any) -> Optional[TriageReport]:
    """Report saved by a previous run, or ``None`` (missing or unreadable)."""
    try:
        raw = bv.query_metadata(METADATA_KEY)
    except Exception:
        return None
    try:
        return TriageReport.from_json(raw)
    except ParseError as exc:
        _log("warn", f"stored report is unreadable: {exc}")
        return None


@dataclass(frozen=True)
class IoctlConstant:
    info: IOCTLInfo
    confidence: str


def _il_constants(func: Any, address: int) -> Set[int]:
    """Constants Binary Ninja computed for the instruction (also movz/movk-built values)."""
    values: Set[int] = set()
    getter = _attr(func, "get_constants_referenced_by")
    if callable(getter):
        try:
            for ref in list(getter(address))[:64]:
                value = _attr(ref, "value")
                if isinstance(value, int) and not isinstance(value, bool):
                    values.add(value)
        except Exception:
            pass
    for name in ("get_llil_at", "get_low_level_il_at"):
        getter = _attr(func, name)
        if not callable(getter):
            continue
        try:
            llil = getter(address)
        except Exception:
            continue
        for il in (llil, _attr(llil, "mlil")):
            stack = [il]
            seen = 0
            while stack and seen < 256:
                node = stack.pop()
                seen += 1
                if node is None:
                    continue
                possible = _attr(node, "value")
                kind = str(_attr(_attr(possible, "type"), "name", ""))
                if kind.endswith("ConstantValue") or kind.endswith("ConstantPointerValue"):
                    value = _attr(possible, "value")
                    if isinstance(value, int) and not isinstance(value, bool):
                        values.add(value)
                for attr in ("src", "left", "right", "dest"):
                    child = _attr(node, attr)
                    if _is_il(child):
                        stack.append(child)
        break
    return values


def decode_constants_at(bv: Any, address: int, max_length: int = 16) -> List[IOCTLInfo]:
    """Decode IOCTL-looking integer operands of the instruction at ``address``."""
    return [c.info for c in decode_constants_with_confidence(bv, address, max_length)]


def decode_constants_with_confidence(bv: Any, address: int, max_length: int = 16) -> List[IoctlConstant]:
    """Like :func:`decode_constants_at`, with the confidence of each value.

    Disassembly tokens are combined with the constants Binary Ninja's IL computed
    for the instruction, so values built over several instructions (ARM64
    ``movz``/``movk``) are found too.
    """
    arch = None
    func = _containing_function(bv, address)
    if func is not None:
        arch = _attr(func, "arch")
    if arch is None:
        arch = _attr(bv, "arch")
    raw: Set[int] = set()
    data = _read(bv, address, max_length)
    if arch is not None and data:
        try:
            decoded = arch.get_instruction_text(data, address)
        except Exception:
            decoded = None
        tokens = (decoded[0] if isinstance(decoded, tuple) else decoded) if decoded else []
        for token in list(tokens or [])[:256]:
            token_type = _attr(token, "type")
            type_name = _attr(token_type, "name")
            if not isinstance(type_name, str):
                type_name = str(token_type)
            if type_name.rsplit(".", 1)[-1] not in ("IntegerToken", "PossibleAddressToken"):
                continue
            value = _attr(token, "value")
            if isinstance(value, int) and not isinstance(value, bool):
                raw.add(value)
    if func is not None:
        raw.update(_il_constants(func, address))
    values: Dict[int, str] = {}
    for value in raw:
        normalized = normalize_constant(value, 0)
        if normalized is None:
            continue
        confidence = heuristic_confidence(normalized)
        if confidence is None:
            continue
        values[normalized] = confidence
    return [IoctlConstant(decode_ioctl(v), values[v]) for v in sorted(values)]


def comment_constants_at(bv: Any, address: int) -> List[IoctlConstant]:
    """Decode the IOCTL constants at ``address`` and add them as a comment (one undo action)."""
    return comment_constants_with_count(bv, address)[0]


def comment_constants_with_count(bv: Any, address: int) -> Tuple[List[IoctlConstant], int]:
    """Like :func:`comment_constants_at`; also returns how many comment lines were new.

    The lines are recorded in the annotation log, so *Remove Annotations* removes
    them, while a re-run of the analysis never treats them as stale."""
    found = decode_constants_with_confidence(bv, address)
    if not found:
        return [], 0
    added = 0
    log = _load_log(bv)
    with _undo_scope(bv):
        for constant in found:
            text = f"IOCTL {constant.info.label()} [{constant.confidence} confidence]"
            try:
                new, start = _add_comment(bv, address, text)
            except Exception as exc:
                _log("warn", f"comment 0x{address:x}: {exc!r}")
                continue
            added += int(new)
            if new or (address, start, text) in log.comments:  # never claim a line the user typed
                log = log.with_manual_comment(address, start, text)
    _store_log(bv, log)
    return found, added


def run_analysis(
    bv: Any,
    options: Optional[AnalysisOptions] = None,
    *,
    progress: Optional[ProgressFn] = None,
    cancelled: Optional[CancelFn] = None,
) -> Tuple[TriageReport, ApplyResult]:
    """Wait for auto-analysis, analyse, apply (per ``options``) and persist the report."""
    options = options or AnalysisOptions()
    busy_note = wait_for_analysis(bv, progress) if options.wait_for_analysis else None
    report = analyze_view(bv, options, progress=progress, cancelled=cancelled)
    if busy_note:
        report = replace(report, notes=merge_notes([busy_note], report.notes))
    # Last chance to cancel: apply_report is one undo group, so it is either applied whole or not at all.
    if cancelled is not None and _cancel_requested(cancelled):
        raise AnalysisCancelled("analysis cancelled")
    if options.modifies_database and progress is not None:
        try:
            progress("applying the results")
        except Exception:
            pass
    applied = apply_report(bv, report, options, progress=progress) if options.modifies_database else ApplyResult()
    for error in applied.errors[:20]:
        _log("warn", error)
    created = report.applied.functions_created if report.applied is not None else ()
    if options.modifies_database or created:
        report = replace(report, applied=applied.to_changes(created))
    fitted = fit_report(report)
    if fitted is not report:
        _log("warn", f"only {len(fitted.ioctls)} of {len(report.ioctls)} IOCTL sites fit in the stored report")
        report = fitted
    store_report(bv, report)
    return report, applied
