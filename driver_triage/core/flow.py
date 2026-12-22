"""Request data flow inside IOCTL handlers (MLIL and HLIL).

A single, flow-insensitive pass over one function tracks *labels* attached to
variables, stack slots and expressions:

* ``irp`` / ``iosl``   - the ``PIRP`` and ``IO_STACK_LOCATION`` pointers,
* ``code``             - values derived from ``IoControlCode`` (with the
  subtract/shift/mask chain applied by the compiler, see :class:`Label`),
* ``type3`` / ``user_buffer`` / ``fastio_*`` / ``unsafe_*`` - raw user-mode pointers,
* ``system_buffer`` / ``mdl`` / ``in_len`` / ``out_len`` / ``requestor_mode``.

From these the pass derives :class:`HandlerFacts` (which request fields are
read, whether lengths are compared, which probes are made on which pointer),
IOCTL code candidates that are *provably* compared against the control code
(``derived``) or merely look like one (heuristic fallback), the branch that
handles each code, data-table dispatch references and the values passed to
callees (so :mod:`.graph` can follow them interprocedurally).

Everything here is pure Python and bounded; malformed trees are ignored.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from .dispatch import irp_layout, wdf_params_layout
from .il import (
    ASSIGN_OPS,
    CALL_OPS,
    CMP_EQ_OPS,
    CMP_OPS,
    CONST_OPS,
    LOAD_OPS,
    STORE_OPS,
    ILExpr,
    ILFunction,
    ILVar,
    const_value,
    decompose_address,
    mask_pointer,
    memory_target,
    strip_wrappers,
    var_of,
)
from .ioctl import is_plausible_ioctl, normalize_constant

__all__ = [
    "Label", "K_IRP", "K_IOSL", "K_CODE", "K_TYPE3", "K_USER_BUFFER", "K_SYSTEM_BUFFER", "K_MDL", "K_IN_LEN",
    "K_OUT_LEN", "K_REQUESTOR_MODE", "K_FASTIO_IN", "K_FASTIO_OUT", "K_UNSAFE_IN", "K_UNSAFE_OUT",
    "USER_POINTER_KINDS", "LENGTH_KINDS", "HandlerFacts", "BranchFacts", "ConstantUse", "PartialUse",
    "TableRef", "ParamFlow", "FunctionAnalysis", "analyze_function", "framework_seeds", "normalize_import_name",
    "PROBE_CALLS", "COPY_ROUTINES", "USER_ADDRESS_LIMITS", "IOCTL_CONTEXTS", "MAX_TRAVERSAL_NODES",
    "RAISING_PROBES", "call_name", "HELPER_CALLEES", "HELPER_CALLEE_PREFIXES", "is_helper_callee",
]

K_IRP = "irp"
K_IOSL = "iosl"
K_CODE = "code"
K_TYPE3 = "type3"
K_USER_BUFFER = "user_buffer"
K_SYSTEM_BUFFER = "system_buffer"
K_MDL = "mdl"
K_IN_LEN = "in_len"
K_OUT_LEN = "out_len"
K_REQUESTOR_MODE = "requestor_mode"
K_FASTIO_IN = "fastio_input"
K_FASTIO_OUT = "fastio_output"
K_UNSAFE_IN = "unsafe_input"
K_UNSAFE_OUT = "unsafe_output"

#: Raw user-mode pointers (no I/O manager buffering or validation).
USER_POINTER_KINDS = frozenset({K_TYPE3, K_USER_BUFFER, K_FASTIO_IN, K_FASTIO_OUT, K_UNSAFE_IN, K_UNSAFE_OUT})
#: Kinds whose *field read* already counts as using the raw pointer.
_SOURCE_ON_READ = frozenset({K_TYPE3, K_USER_BUFFER})
#: Kinds that count as used when dereferenced or handed to an import.
_SOURCE_ON_USE = USER_POINTER_KINDS - _SOURCE_ON_READ
LENGTH_KINDS = frozenset({K_IN_LEN, K_OUT_LEN})

#: IOCTL site contexts: comparison, switch case, switch-base subtraction, relational
#: (range) comparison, function-number-only dispatch and data-table dispatch.
IOCTL_CONTEXTS = ("cmp", "case", "sub", "range", "function", "table")

#: name -> index of the pointer argument that is validated (``None``: no pointer argument).
PROBE_CALLS: Mapping[str, Optional[int]] = {
    "ProbeForRead": 0, "ProbeForWrite": 0, "MmSecureVirtualMemory": 0, "MmSecureVirtualMemoryEx": 0,
    "MmProbeAndLockPages": None, "MmProbeAndLockProcessPages": None, "MmProbeAndLockSelectedPages": None,
    "WdfRequestProbeAndLockUserBufferForRead": 2, "WdfRequestProbeAndLockUserBufferForWrite": 2,
}
#: name -> (destination, source, size) argument indexes.
COPY_ROUTINES: Mapping[str, Tuple[int, int, int]] = {
    "memcpy": (0, 1, 2), "memmove": (0, 1, 2), "RtlCopyMemory": (0, 1, 2), "RtlMoveMemory": (0, 1, 2),
    "RtlCopyBytes": (0, 1, 2), "RtlCopyMemoryNonTemporal": (0, 1, 2), "memcpy_s": (0, 2, 3),
    "memmove_s": (0, 2, 3),
}
#: ``MmUserProbeAddress`` / ``MmHighestUserAddress`` values on x64 and x86.
USER_ADDRESS_LIMITS = frozenset({0x7FFFFFFF0000, 0x7FFFFFFEFFFF, 0x7FFF0000, 0x7FFEFFFF})
_LIMIT_SYMBOLS = frozenset({"MmUserProbeAddress", "MmHighestUserAddress"})
#: Probes that raise an exception on a bad pointer and therefore need ``__try/__except``.
RAISING_PROBES = frozenset({"ProbeForRead", "ProbeForWrite", "MmProbeAndLockPages", "MmProbeAndLockProcessPages",
                            "MmProbeAndLockSelectedPages"})
_PREVIOUS_MODE = frozenset({"ExGetPreviousMode", "KeGetPreviousMode"})
_ZERO_MIN_SIZE = frozenset({"WdfRequestRetrieveInputBuffer", "WdfRequestRetrieveOutputBuffer",
                            "WdfRequestRetrieveInputWdmMdl", "WdfRequestRetrieveOutputWdmMdl"})
#: KMDF calls that write request values through pointer arguments: name -> ((index, kind), ...).
_WDF_OUT_PARAMS: Mapping[str, Tuple[Tuple[int, str], ...]] = {
    "WdfRequestRetrieveUnsafeUserInputBuffer": ((3, K_UNSAFE_IN), (4, K_IN_LEN)),
    "WdfRequestRetrieveUnsafeUserOutputBuffer": ((3, K_UNSAFE_OUT), (4, K_OUT_LEN)),
    "WdfRequestRetrieveInputBuffer": ((4, K_IN_LEN),),
    "WdfRequestRetrieveOutputBuffer": ((4, K_OUT_LEN),),
}
#: Routines that are never "the code handling an IOCTL": statically linked CRT and
#: Rtl helpers, tracing/logging wrappers and compiler support routines.
HELPER_CALLEES = frozenset({
    "memset", "memcpy", "memmove", "memcmp", "memchr", "memcpy_s", "memmove_s", "memset_s", "strlen", "wcslen",
    "strnlen", "wcsnlen", "strcpy", "wcscpy", "strncpy", "wcsncpy", "strcpy_s", "wcscpy_s", "strncpy_s",
    "wcsncpy_s", "strcat", "wcscat", "strcat_s", "wcscat_s", "strcmp", "wcscmp", "strncmp", "wcsncmp", "_stricmp",
    "_wcsicmp", "_strnicmp", "_wcsnicmp", "sprintf", "swprintf", "_snprintf", "_snwprintf", "sprintf_s",
    "swprintf_s", "_vsnprintf", "_vsnwprintf", "vsprintf", "vswprintf",
    "RtlZeroMemory", "RtlSecureZeroMemory", "RtlFillMemory", "RtlCopyMemory", "RtlMoveMemory", "RtlCopyBytes",
    "RtlCompareMemory", "RtlCopyMemoryNonTemporal", "RtlInitUnicodeString", "RtlInitAnsiString",
    "DbgPrint", "DbgPrintEx", "vDbgPrintEx", "vDbgPrintExWithPrefix", "DbgPrintReturnControlC", "DbgBreakPoint",
    "KdPrint", "KdPrintEx", "KeBugCheck", "KeBugCheckEx",
    "WppAutoLogTrace", "WppAutoLogStart", "WppAutoLogStop", "WppInitKm", "WppCleanupKm", "WppLoadTracingSupport",
    "WppTraceCallback", "EtwWrite", "EtwWriteEx", "EtwWriteTransfer", "EtwWriteString", "EtwEventEnabled",
    "EtwProviderEnabled",
    "__security_check_cookie", "__report_gsfailure", "__GSHandlerCheck", "__chkstk", "_chkstk", "__alloca_probe",
    "_alloca_probe", "_guard_check_icall", "_guard_check_icall_nop", "_guard_dispatch_icall",
    "_guard_dispatch_icall_nop", "_guard_xfg_dispatch_icall_nop", "__guard_dispatch_icall_fptr",
    "__guard_xfg_dispatch_icall_fptr",
})
#: Name prefixes of generated tracing code (WPP ``WPP_SF_*``, the inflight trace
#: recorder, manifest-based ETW ``McTemplateK0*`` and TraceLogging) and of the
#: safe-string helpers.
HELPER_CALLEE_PREFIXES = ("WPP_SF_", "WPP_RECORDER_", "WppRecorder", "WppAutoLog", "McTemplateK0", "McTemplateU0",
                          "McGenEventWrite", "McGenEventRegister", "McGenEventUnregister", "_tlgWrite", "_TlgWrite",
                          "TraceLogging", "RtlStringCb", "RtlStringCch", "RtlUnicodeStringCb",
                          "RtlUnicodeStringCch")
MAX_TRAVERSAL_NODES = 400_000
_MAX_DEPTH = 512
_MAX_SUBTREE_NODES = 20_000
#: visited nodes between two cancellation polls of analyze_function
_CHECK_INTERVAL = 4096
_MAX_RESULTS = 4096
_U32 = 0xFFFFFFFF


# ------------------------------------------------------------------------ names

_STDCALL_RE = re.compile(r"^[_@]?([A-Za-z_][A-Za-z0-9_]*)@\d+$")
_IMPORT_PREFIXES = ("__imp__", "__imp_", "_imp__", "_imp_")


def normalize_import_name(name: object) -> str:
    """``"ntoskrnl!__imp_ProbeForRead"`` / ``"_ProbeForRead@12"`` -> ``"ProbeForRead"``."""
    if not isinstance(name, str):
        return ""
    text = name.strip()[:512]
    if "!" in text:
        text = text.rsplit("!", 1)[1]
    if "::" in text:
        text = text.rsplit("::", 1)[1]
    for prefix in _IMPORT_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    match = _STDCALL_RE.match(text)
    if match:
        text = match.group(1)
    return text


# ------------------------------------------------------------------------ labels


@dataclass(frozen=True)
class Label:
    """What a value is.  For ``code`` values the compiler's arithmetic is kept:
    the value equals ``((IoControlCode - delta) [& mask]) >> shift [& mask]`` where
    ``mask_first`` says whether the mask was applied before the shift."""

    kind: str
    delta: int = 0
    shift: int = 0
    mask: int = -1
    mask_first: bool = False

    @property
    def is_plain(self) -> bool:
        return self.shift == 0 and self.mask == -1

    def sub(self, amount: int) -> Optional["Label"]:
        if self.kind != K_CODE or not self.is_plain:
            return None
        return replace(self, delta=(self.delta + amount) & _U32)

    def shifted(self, amount: int) -> Optional["Label"]:
        if self.kind != K_CODE or not 0 < amount < 32 or self.shift:
            return None
        if self.delta and (self.mask != -1 or amount != 2):
            return None  # only the jump-table shape ``(code - base) >> 2`` keeps a delta
        return replace(self, shift=amount, mask_first=self.mask != -1)

    def masked(self, mask: int) -> Optional["Label"]:
        if self.kind != K_CODE or self.delta or mask <= 0 or self.mask != -1:
            return None
        return replace(self, mask=mask & _U32, mask_first=False)

    def decode(self, constant: int) -> Optional[Tuple[str, int]]:
        """Interpret ``constant`` compared with this value: ``("full", code)``,
        ``("function", n)``, ``("device", n)``, ``("method", n)`` or ``("access", n)``."""
        if self.kind != K_CODE:
            return None
        if self.is_plain:
            return "full", (constant + self.delta) & _U32
        if self.delta:
            if self.shift == 2 and self.mask == -1:
                return "full", (self.delta + ((constant << 2) & _U32)) & _U32
            return None
        shift, mask, first = self.shift, self.mask, self.mask_first
        if shift == 2 and ((not first and mask == 0xFFF) or (first and mask == 0x3FFC)):
            return "function", constant & 0xFFF
        if shift == 16 and (mask in (-1, 0xFFFF) or first):
            return "device", constant & 0xFFFF
        if shift == 0 and mask == 0xFFFF0000:
            return "device", (constant >> 16) & 0xFFFF
        if shift == 0 and mask == 3:
            return "method", constant & 3
        if (shift == 14 and mask == 3 and not first) or (shift == 14 and first and mask == 0xC000):
            return "access", constant & 3
        if shift == 0 and mask == 0xC000:
            return "access", (constant >> 14) & 3
        return None


def framework_seeds(framework: str) -> Dict[int, Label]:
    """Parameter labels of a handler's entry: ``wdm`` dispatch routines and
    ``EvtDeviceWdmIrpPreprocess`` (``Irp`` is parameter 1), KMDF ``EvtIoDeviceControl``
    (lengths and ``IoControlCode`` are parameters 2-4) and ``FastIoDeviceControl``."""
    if framework == "wdm":
        return {1: Label(K_IRP)}
    if framework == "kmdf":
        return {2: Label(K_OUT_LEN), 3: Label(K_IN_LEN), 4: Label(K_CODE)}
    if framework == "fastio":
        return {2: Label(K_FASTIO_IN), 3: Label(K_IN_LEN), 4: Label(K_FASTIO_OUT), 5: Label(K_OUT_LEN),
                6: Label(K_CODE)}
    return {}


# ------------------------------------------------------------------------ results


@dataclass(frozen=True)
class HandlerFacts:
    """What a dispatch routine (and the callees analysed with it) touches."""

    reads_user_buffer: bool = False
    reads_type3_input_buffer: bool = False
    reads_system_buffer: bool = False
    reads_mdl_address: bool = False
    reads_io_control_code: bool = False
    referenced_names: FrozenSet[str] = frozenset()
    functions_analyzed: int = 1
    compares_input_length: bool = False
    compares_output_length: bool = False
    copies_with_user_length: bool = False
    information_from_length: bool = False
    mdl_null_checked: bool = False
    checks_requestor_mode: bool = False
    inline_probe: bool = False
    probed_kinds: FrozenSet[str] = frozenset()
    user_pointer_sources: FrozenSet[str] = frozenset()
    #: user-pointer kinds read on a call path without any probe (only meaningful with ``path_tracked``)
    unprobed_sources: FrozenSet[str] = frozenset()
    path_tracked: bool = False
    intrinsics: FrozenSet[str] = frozenset()
    probe_sites: FrozenSet[int] = frozenset()
    zero_min_size_retrievals: FrozenSet[str] = frozenset()

    def merge(self, other: "HandlerFacts") -> "HandlerFacts":
        values: Dict[str, Any] = {}
        for name in self.__dataclass_fields__:
            mine, theirs = getattr(self, name), getattr(other, name)
            if name == "functions_analyzed":
                values[name] = mine + theirs
            elif isinstance(mine, frozenset):
                values[name] = mine | theirs
            else:
                values[name] = mine or theirs
        return HandlerFacts(**values)

    def with_names(self, names: Iterable[str]) -> "HandlerFacts":
        extra = frozenset(normalize_import_name(n) for n in names if isinstance(n, str))
        return replace(self, referenced_names=self.referenced_names | (extra - {""}))

    @property
    def compares_length(self) -> bool:
        return self.compares_input_length or self.compares_output_length


@dataclass(frozen=True)
class BranchFacts:
    """Facts about the code that handles one IOCTL (a switch case or ``if`` branch)."""

    input_length_checks: Tuple[int, ...] = ()
    output_length_checks: Tuple[int, ...] = ()
    probes: Tuple[str, ...] = ()
    uses_system_buffer: bool = False
    uses_user_pointer: bool = False
    copies_with_user_length: bool = False


@dataclass(frozen=True)
class ConstantUse:
    """A constant that plausibly is an IOCTL code, with where/how it was used."""

    value: int
    address: int
    context: str  # see IOCTL_CONTEXTS
    derived: bool = False  # compared against a value derived from IoControlCode
    handler: Optional[int] = None  # first address of the branch that handles the code
    callee: Optional[int] = None  # the branch's handling callee (see _Collector._branch_info)
    branch: Optional[BranchFacts] = None


@dataclass(frozen=True)
class PartialUse:
    """A comparison against part of the control code (``kind`` is function/device/method/access)."""

    kind: str
    value: int
    address: int


@dataclass(frozen=True)
class TableRef:
    """``table[i].Code == IoControlCode``: entries start at ``base`` every ``stride``
    bytes (``0`` when unknown) with the code ``code_offset`` bytes into each entry."""

    address: int
    base: int
    stride: int
    code_offset: int


@dataclass(frozen=True)
class ParamFlow:
    """``target(..., params[index] = <label>, ...)``."""

    target: int
    index: int
    label: Label
    address: int


@dataclass(frozen=True)
class FunctionAnalysis:
    start: int
    facts: HandlerFacts
    candidates: Tuple[ConstantUse, ...] = ()
    partials: Tuple[PartialUse, ...] = ()
    tables: Tuple[TableRef, ...] = ()
    flows: Tuple[ParamFlow, ...] = ()
    callees: Tuple[int, ...] = ()
    sources: Tuple[Tuple[str, int], ...] = ()
    local_probe: bool = False
    truncated: bool = False
    #: ``True`` when a result cap (candidates, partial comparisons, tables) refused new items or a
    #: branch was larger than the per-branch traversal cap (its facts are then unknown)
    capped: bool = False


# ------------------------------------------------------------------------ state


class _Flow:
    """Labels of variables/stack slots plus the constant/pointer facts needed to
    recognise table dispatch and stack out-parameters."""

    __slots__ = ("pointer_size", "irp", "wdf", "labels", "stack", "addr_vars", "consts", "scaled",
                 "indexed", "increments", "limit_vars")

    def __init__(self, pointer_size: int) -> None:
        self.pointer_size = pointer_size
        self.irp = irp_layout(pointer_size)
        self.wdf = wdf_params_layout(pointer_size)
        self.labels: Dict[str, Label] = {}
        self.stack: Dict[int, Label] = {}
        self.addr_vars: Dict[str, int] = {}
        self.consts: Dict[str, int] = {}
        self.scaled: Dict[str, int] = {}
        self.indexed: Dict[str, Tuple[int, int]] = {}
        self.increments: Dict[str, int] = {}
        self.limit_vars: Set[str] = set()

    def clone(self) -> "_Flow":
        other = _Flow.__new__(_Flow)
        other.pointer_size, other.irp, other.wdf = self.pointer_size, self.irp, self.wdf
        other.labels, other.stack, other.addr_vars = dict(self.labels), dict(self.stack), dict(self.addr_vars)
        other.consts, other.scaled, other.indexed = dict(self.consts), dict(self.scaled), dict(self.indexed)
        other.increments, other.limit_vars = dict(self.increments), set(self.limit_vars)
        return other

    # ----------------------------------------------------------- addresses
    def stack_address(self, expr: Any, depth: int = 0) -> Optional[int]:
        """Stack offset designated by ``&var``, ``&var.field``, a pointer copy or ``ptr + k``."""
        expr = strip_wrappers(expr)
        if not isinstance(expr, ILExpr) or depth > 8:
            return None
        if expr.op in ("ADDRESS_OF", "ADDRESS_OF_FIELD"):
            var = expr.get("src")
            if not isinstance(var, ILVar):
                var = var_of(var)
            if not isinstance(var, ILVar) or var.kind != "stack":
                return None
            extra = expr.get("offset", 0) if expr.op == "ADDRESS_OF_FIELD" else 0
            if isinstance(extra, bool) or not isinstance(extra, int):
                return None
            return var.storage + extra
        var = var_of(expr)
        if var is not None:
            return self.addr_vars.get(var.ident)
        if expr.op in ("ADD", "SUB"):
            split = decompose_address(expr)
            if split is not None and split[0] is not expr and split[1]:
                base = self.stack_address(split[0], depth + 1)
                if base is not None:
                    return base + split[1]
        return None

    def constant(self, expr: Any) -> Optional[int]:
        expr = strip_wrappers(expr)
        value = const_value(expr)
        if value is not None:
            return value
        var = var_of(expr)
        return self.consts.get(var.ident) if var is not None else None

    # ---------------------------------------------------------------- labels
    def _var_label(self, var: ILVar) -> Optional[Label]:
        if var.kind == "stack":
            return self.stack.get(var.storage)
        return self.labels.get(var.ident)

    def _field_label(self, base: Label, offset: int) -> Optional[Label]:
        irp = self.irp
        if base.kind == K_IRP:
            return {
                irp.irp_current_stack_location: Label(K_IOSL), irp.irp_user_buffer: Label(K_USER_BUFFER),
                irp.irp_system_buffer: Label(K_SYSTEM_BUFFER), irp.irp_mdl_address: Label(K_MDL),
                irp.irp_requestor_mode: Label(K_REQUESTOR_MODE),
            }.get(offset)
        if base.kind == K_IOSL:
            return {
                irp.iosl_io_control_code: Label(K_CODE), irp.iosl_type3_input_buffer: Label(K_TYPE3),
                irp.iosl_input_buffer_length: Label(K_IN_LEN), irp.iosl_output_buffer_length: Label(K_OUT_LEN),
            }.get(offset)
        return None

    def label(self, expr: Any, depth: int = 0) -> Optional[Label]:
        if depth > 24:
            return None
        node = strip_wrappers(expr)
        if not isinstance(node, ILExpr):
            return None
        var = var_of(node)
        if var is not None:
            return self._var_label(var)
        op = node.op
        if op in ("VAR_FIELD", "STRUCT_FIELD"):
            inner = node.get("src")
            inner_var = inner if isinstance(inner, ILVar) else var_of(inner)
            offset = node.get("offset", 0)
            if isinstance(inner_var, ILVar) and isinstance(offset, int) and not isinstance(offset, bool):
                if inner_var.kind == "stack":
                    return self.stack.get(inner_var.storage + offset)
                return None
        if op in ("ADD", "SUB"):
            left, right = strip_wrappers(node.get("left")), strip_wrappers(node.get("right"))
            right_const, left_const = const_value(right), const_value(left)
            if right_const is not None and left_const is None:
                inner = self.label(left, depth + 1)
                if inner is not None:
                    return inner.sub(right_const if op == "SUB" else -right_const)
            elif op == "ADD" and left_const is not None and right_const is None:
                inner = self.label(right, depth + 1)
                if inner is not None:
                    return inner.sub(-left_const)
            return None
        if op in ("LSR", "ASR"):
            amount = const_value(strip_wrappers(node.get("right")))
            inner = self.label(node.get("left"), depth + 1)
            if inner is not None and amount is not None:
                return inner.shifted(amount)
            return None
        if op == "AND":
            left, right = node.get("left"), node.get("right")
            for value_side, mask_side in ((left, right), (right, left)):
                mask = const_value(strip_wrappers(mask_side))
                if mask is None:
                    continue
                inner = self.label(value_side, depth + 1)
                if inner is not None:
                    return inner.masked(mask)
            return None
        if op in LOAD_OPS or op == "STRUCT_FIELD":
            target = memory_target(node)
            if target is None:
                return None
            base, offset = target
            base_label = self.label(base, depth + 1)
            if base_label is not None:
                return self._field_label(base_label, offset)
            slot = self.stack_address(base)
            if slot is not None:
                return self.stack.get(slot + offset)
        return None

    # ----------------------------------------------------------- definitions
    def define(self, dest: ILVar, src: Any, op: str, extra_offset: int = 0) -> None:
        """Apply ``dest = src`` (``SET_VAR_FIELD`` writes only part of ``dest``)."""
        ident = dest.ident
        partial = op in ("SET_VAR_FIELD", "SET_VAR_ALIASED_FIELD", "SET_VAR_SPLIT")
        label = None if partial else self.label(src)
        pointer = None if partial else self.stack_address(src)
        constant = None if partial else self.constant(src)
        scale = None if partial else _scale_of(src, self)
        indexed = None if partial else _indexed_of(src, self)
        increment = None if partial else _increment_of(dest, src)
        limit = (not partial) and _is_limit_load(src, self)
        for table in (self.labels, self.addr_vars, self.consts, self.scaled, self.indexed):
            table.pop(ident, None)
        self.limit_vars.discard(ident)
        if dest.kind == "stack":
            slot = dest.storage + (extra_offset if partial else 0)
            if partial:
                self.stack.pop(slot, None)
            elif label is not None:
                self.stack[dest.storage] = label
            else:
                self.stack.pop(dest.storage, None)
        if partial:
            return
        if label is not None and dest.kind != "stack":
            self.labels[ident] = label
        if pointer is not None:
            self.addr_vars[ident] = pointer
        if constant is not None:
            self.consts[ident] = constant
        if scale is not None:
            self.scaled[ident] = scale
        if indexed is not None:
            self.indexed[ident] = indexed
        if increment is not None:
            self.increments[ident] = increment
        if limit:
            self.limit_vars.add(ident)

    def kill(self, var: ILVar) -> None:
        for table in (self.labels, self.addr_vars, self.consts, self.scaled, self.indexed):
            table.pop(var.ident, None)
        self.limit_vars.discard(var.ident)
        if var.kind == "stack":
            self.stack.pop(var.storage, None)


def _scale_of(src: Any, flow: _Flow) -> Optional[int]:
    node = strip_wrappers(src)
    if not isinstance(node, ILExpr) or node.op not in ("MUL", "LSL"):
        return None
    left, right = strip_wrappers(node.get("left")), strip_wrappers(node.get("right"))
    amount = const_value(right)
    if amount is None:
        amount, left = const_value(left), right
    if amount is None or var_of(left) is None:
        return None
    if node.op == "LSL":
        return 1 << amount if 0 <= amount < 12 else None
    return amount if 0 < amount <= 0x1000 else None


def _terms(expr: Any, out: List[Any], depth: int = 0) -> None:
    node = strip_wrappers(expr)
    if isinstance(node, ILExpr) and node.op == "ADD" and depth < 8:
        _terms(node.get("left"), out, depth + 1)
        _terms(node.get("right"), out, depth + 1)
    else:
        out.append(node)


def _table_parts(expr: Any, flow: _Flow) -> Tuple[Optional[int], int, Optional[str], int]:
    """``(table base, stride, induction variable, constant offset)`` of an address expression."""
    terms: List[Any] = []
    _terms(expr, terms)
    base: Optional[int] = None
    stride = 0
    induction: Optional[str] = None
    offset = 0
    for term in terms:
        value = const_value(term)
        var = var_of(term)
        if isinstance(term, ILExpr) and term.op == "CONST_PTR" and value is not None:
            base = value
        elif value is not None:
            offset += value
        elif var is not None and var.ident in flow.indexed:
            base, stride = flow.indexed[var.ident]
        elif var is not None and var.ident in flow.scaled:
            stride = flow.scaled[var.ident]
        elif var is not None and var.ident in flow.consts and flow.consts[var.ident] >= 0x10000:
            base = flow.consts[var.ident]
            induction = var.ident
        else:
            scale = _scale_of(term, flow)
            if scale is not None:
                stride = scale
    return base, stride, induction, offset


def _indexed_of(src: Any, flow: _Flow) -> Optional[Tuple[int, int]]:
    node = strip_wrappers(src)
    if not isinstance(node, ILExpr) or node.op != "ADD":
        return None
    base, stride, _, _ = _table_parts(node, flow)
    if base is None or not stride:
        return None
    return base, stride


def _increment_of(dest: ILVar, src: Any) -> Optional[int]:
    """``v = v + c`` -> ``c``."""
    node = strip_wrappers(src)
    if not isinstance(node, ILExpr) or node.op != "ADD":
        return None
    left, right = strip_wrappers(node.get("left")), strip_wrappers(node.get("right"))
    for var_side, const_side in ((left, right), (right, left)):
        var, amount = var_of(var_side), const_value(const_side)
        if var is not None and amount is not None and var.ident == dest.ident and 0 < amount <= 0x1000:
            return amount
    return None


def _node_name(node: Any) -> str:
    node = strip_wrappers(node)
    if isinstance(node, ILExpr) and node.op in CONST_OPS:
        return normalize_import_name(node.get("name"))
    return ""


def _is_limit_load(src: Any, flow: _Flow) -> bool:
    node = strip_wrappers(src)
    if not isinstance(node, ILExpr) or node.op not in LOAD_OPS:
        return False
    target = memory_target(node)
    return target is not None and target[1] == 0 and _node_name(target[0]) in _LIMIT_SYMBOLS


def _call_name(node: ILExpr, wdf_calls: Mapping[int, str]) -> str:
    name = wdf_calls.get(node.address) if node.address else None
    if name:
        return name
    dest = strip_wrappers(node.get("dest"))
    name = _node_name(dest)
    if name:
        return name
    if isinstance(dest, ILExpr) and dest.op in LOAD_OPS:  # call [__imp_X]
        target = memory_target(dest)
        if target is not None and target[1] == 0:
            return _node_name(target[0])
    return ""


def is_helper_callee(name: object) -> bool:
    """``True`` for CRT/Rtl, tracing and compiler helpers (see :data:`HELPER_CALLEES`),
    also behind a ``j_`` thunk or an import decoration."""
    text = normalize_import_name(name)
    while text.startswith("j_"):
        text = text[2:]
    return bool(text) and (text in HELPER_CALLEES or text.startswith(HELPER_CALLEE_PREFIXES))


def call_name(node: Any) -> str:
    """Name of the routine a call node invokes (import, named function or ``call [__imp_X]``)."""
    if not isinstance(node, ILExpr) or node.op not in CALL_OPS:
        return ""
    return _call_name(node, {})


def _direct_target(node: ILExpr, pointer_size: int) -> Optional[int]:
    dest = strip_wrappers(node.get("dest"))
    if isinstance(dest, ILExpr) and dest.op in ("CONST_PTR", "CONST"):
        value = const_value(dest)
        if value is not None and value > 0:
            return mask_pointer(value, pointer_size)
    return None


# ------------------------------------------------------------------------ traversal


def _traverse(roots: Sequence[ILExpr], max_nodes: int) -> Iterator[Tuple[ILExpr, int, bool]]:
    """Pre-order traversal; assignments and calls are revisited (``post=True``)
    after their operands so definitions take effect in program order."""
    stack: List[Tuple[ILExpr, int, int, bool]] = [(node, node.address, 0, False) for node in reversed(roots)]
    emitted = 0
    while stack:
        node, inherited, depth, post = stack.pop()
        if post:
            yield node, inherited, True
            continue
        if emitted >= max_nodes:
            raise _Truncated()
        emitted += 1
        address = node.address or inherited
        yield node, address, False
        if node.op in ASSIGN_OPS or node.op in CALL_OPS or node.op == "INTRINSIC":
            stack.append((node, address, depth, True))
        if depth >= _MAX_DEPTH:
            continue
        children: List[ILExpr] = []
        for _, value in node.fields:
            if isinstance(value, ILExpr):
                children.append(value)
            elif isinstance(value, tuple):
                for item in value:
                    if isinstance(item, ILExpr):
                        children.append(item)
                    elif isinstance(item, tuple):
                        children.extend(sub for sub in item if isinstance(sub, ILExpr))
        for child in reversed(children):
            stack.append((child, address, depth + 1, False))


class _Truncated(Exception):
    pass


def _operand_size(*nodes: Any) -> int:
    for node in nodes:
        if isinstance(node, ILExpr) and isinstance(node.size, int) and node.size > 0:
            return node.size
    return 0


def _fold(value: int, size: int) -> Optional[int]:
    mask = (1 << 64) - 1 if size == 8 else _U32
    return normalize_constant(value & mask, size)


def _delta_of(expr: Any, deltas: Mapping[str, int], limit: int = 16) -> Optional[int]:
    """``d`` such that ``expr == root - d`` for a variable-based ``expr`` (else ``None``).

    Compilers lower sparse ``switch`` statements on the control code into chains
    such as ``a = code - 0x2D4400; b = a - 0x60C04; if (b == 4)``; ``deltas`` maps
    variables to the amount already subtracted so the real code can be recovered.
    """
    total = 0
    node = expr
    for _ in range(limit):
        node = strip_wrappers(node)
        var = var_of(node)
        if var is not None:
            return total + deltas.get(var.ident, 0)
        if not isinstance(node, ILExpr) or node.op not in ("SUB", "ADD"):
            return None
        left, right = strip_wrappers(node.get("left")), strip_wrappers(node.get("right"))
        right_const, left_const = const_value(right), const_value(left)
        if right_const is not None and left_const is None:
            total += right_const if node.op == "SUB" else -right_const
            node = left
        elif node.op == "ADD" and left_const is not None and right_const is None:
            total -= left_const
            node = right
        else:
            return None
    return None


def _assignment_target(node: ILExpr) -> Optional[ILVar]:
    dest = node.get("dest")
    if isinstance(dest, ILVar):
        return dest
    return var_of(dest)


def _or_terms(node: ILExpr, depth: int = 0) -> List[ILExpr]:
    """``CMP_E`` operands of a (nested) ``OR`` condition."""
    terms: List[ILExpr] = []
    for side in (node.get("left"), node.get("right")):
        side = strip_wrappers(side)
        if isinstance(side, ILExpr):
            if side.op == "CMP_E":
                terms.append(side)
            elif side.op == "OR" and depth < 8:
                terms.extend(_or_terms(side, depth + 1))
    return terms


def _params(node: ILExpr) -> Tuple[Any, ...]:
    params = node.get("params")
    return params if isinstance(params, tuple) else ()


_DEFAULT_NAME_RE = re.compile(r"^(?:j_)?sub_[0-9A-Fa-f]+$")


def _zero_fill_shape(flow: "_Flow", dest: ILExpr, params: Tuple[Any, ...]) -> bool:
    """An unnamed ``f(&x, 0, n)`` call: a statically linked ``memset`` without a symbol."""
    name = _node_name(dest)
    if name and not _DEFAULT_NAME_RE.match(name):
        return False
    return len(params) == 3 and flow.constant(params[1]) == 0 and flow.constant(params[2]) is not None


# ------------------------------------------------------------------------ analysis


class _Collector:
    """One pass over one function (or subtree)."""

    def __init__(self, pointer_size: int, flow: _Flow, *, strict: bool, wdf_calls: Mapping[int, str],
                 max_results: int, mapping: bool = True) -> None:
        self.ps = pointer_size
        self.flow = flow
        self.strict = strict
        self.wdf_calls = wdf_calls
        self.max_results = max_results
        self.mapping = mapping
        self.flags: Dict[str, bool] = {}
        self.names: Set[str] = set()
        self.intrinsics: Set[str] = set()
        self.probed: Set[str] = set()
        self.probe_sites: Set[int] = set()
        self.zero_min: Set[str] = set()
        self.sources: Dict[str, int] = {}
        self.flows: Dict[Tuple[int, int], ParamFlow] = {}
        self.callees: Set[int] = set()
        self.results: Dict[Tuple[int, int, str], ConstantUse] = {}
        self.partials: Dict[Tuple[str, int, int], PartialUse] = {}
        self.tables: Dict[Tuple[int, int], Tuple[int, int, int, Optional[str]]] = {}
        self.branches: Dict[Tuple[int, int], Tuple[Optional[int], Optional[int], Optional[BranchFacts]]] = {}
        self.cond_vars: Dict[str, Tuple[str, Tuple[Tuple[int, int], ...]]] = {}
        self.in_checks: Set[int] = set()
        self.out_checks: Set[int] = set()
        self.deltas: Dict[str, int] = {}
        self.folded: Set[int] = set()
        self.pending: Dict[int, Tuple[Any, ...]] = {}
        self.truncated = False
        #: a cap refused a new candidate, partial or table, or a branch exceeded _MAX_SUBTREE_NODES
        self.capped = False
        #: cancellation poll and the node budget shared by all branch sub-traversals (set by
        #: analyze_function; sub-collectors never map branches, so they never use them)
        self.check: Optional[Callable[[], None]] = None
        self.branch_budget = MAX_TRAVERSAL_NODES

    # -------------------------------------------------------------- results
    def _flag(self, name: str) -> None:
        self.flags[name] = True

    def _source(self, kind: str, address: int) -> None:
        self.sources.setdefault(kind, address)

    def _add(self, value: Optional[int], address: int, context: str, derived: bool,
             must_be_strict: bool = False) -> None:
        if value is None:
            return
        if derived:
            if context != "function" and not is_plausible_ioctl(value, strict=False):
                return
        elif not is_plausible_ioctl(value, strict=self.strict or must_be_strict):
            return
        key = (value, address, context)
        existing = self.results.get(key)
        if existing is None:
            if len(self.results) >= self.max_results:  # the cap limits new keys; known ones are still upgraded
                self.capped = True
                return
            self.results[key] = ConstantUse(value, address, context, derived)
        elif derived and not existing.derived:
            self.results[key] = ConstantUse(value, address, context, derived)

    def _partial(self, kind: str, value: int, address: int) -> None:
        key = (kind, value, address)
        if key in self.partials:
            return
        if len(self.partials) >= self.max_results:
            self.capped = True
            return
        self.partials[key] = PartialUse(kind, value, address)

    # ------------------------------------------------------------ comparisons
    def _cmp_values(self, node: ILExpr, address: int) -> List[Tuple[int, str, bool]]:
        """``(value, context, derived)`` for an IOCTL-looking comparison (no side effects)."""
        out: List[Tuple[int, str, bool]] = []
        context = "cmp" if node.op in CMP_EQ_OPS else "range"
        left, right = node.get("left"), node.get("right")
        for side, other in ((left, right), (right, left)):
            side_s, other_s = strip_wrappers(side), strip_wrappers(other)
            constant = const_value(side_s)
            if constant is None or const_value(other_s) is not None:
                continue
            label = self.flow.label(other_s)
            decoded = label.decode(constant) if label is not None else None
            if decoded is not None and decoded[0] == "full":
                out.append((decoded[1], context, True))
            elif label is None:
                delta = _delta_of(other_s, self.deltas) or 0
                folded = _fold(constant + delta, _operand_size(side_s, other_s, node))
                if folded is not None:
                    out.append((folded, context, False))
        return out

    def on_cmp(self, node: ILExpr, address: int) -> None:
        left, right = node.get("left"), node.get("right")
        flow = self.flow
        for side, other in ((left, right), (right, left)):
            side_s, other_s = strip_wrappers(side), strip_wrappers(other)
            label = flow.label(other_s)
            constant = const_value(side_s)
            if label is not None:
                if label.kind == K_IN_LEN:
                    self._flag("in_cmp")
                    if constant is not None:
                        self.in_checks.add(constant & 0xFFFFFFFFFFFFFFFF)
                elif label.kind == K_OUT_LEN:
                    self._flag("out_cmp")
                    if constant is not None:
                        self.out_checks.add(constant & 0xFFFFFFFFFFFFFFFF)
                elif label.kind == K_MDL and constant == 0:
                    self._flag("mdl_null")
                elif label.kind == K_REQUESTOR_MODE:
                    self._flag("mode")
                elif label.kind in USER_POINTER_KINDS:
                    limit = constant is not None and mask_pointer(constant, self.ps) in USER_ADDRESS_LIMITS
                    var = var_of(side_s)
                    if limit or _is_limit_load(side_s, flow) or (var is not None and var.ident in flow.limit_vars):
                        self._flag("inline_probe")
                        self.probed.add(label.kind)
            elif constant is not None and mask_pointer(constant, self.ps) in USER_ADDRESS_LIMITS:
                self._flag("inline_probe")
            if label is not None and label.kind == K_CODE and constant is not None:
                decoded = label.decode(constant)
                if decoded is not None and decoded[0] != "full":
                    self._partial(decoded[0], decoded[1], address)
                    if decoded[0] == "function":
                        self._add(decoded[1], address, "function", True)
            if (label is not None and label.kind == K_CODE and label.is_plain and not label.delta
                    and node.op in CMP_EQ_OPS):
                self._table_candidate(other_s, side_s, address)
        for value, context, derived in self._cmp_values(node, address):
            self._add(value, address, context, derived)

    def _table_candidate(self, code_side: Any, table_side: Any, address: int) -> None:
        node = strip_wrappers(table_side)
        if not isinstance(node, ILExpr) or node.op not in LOAD_OPS:
            return
        extra = node.get("offset", 0) if node.op in ("LOAD_STRUCT", "DEREF_FIELD") else 0
        if isinstance(extra, bool) or not isinstance(extra, int):
            return
        base, stride, induction, offset = _table_parts(node.get("src"), self.flow)
        offset += extra
        if base is None or not 0 <= offset < 0x1000:
            return
        if (address, base) in self.tables:
            return
        if len(self.tables) >= 64:
            self.capped = True
            return
        self.tables[(address, base)] = (base, stride, offset, induction)

    # ---------------------------------------------------------------- branches
    def _branch_info(self, body: Any) -> Tuple[Optional[int], Optional[int], Optional[BranchFacts]]:
        """``(first address, handling callee, facts)`` of the code that handles one IOCTL.

        The handling callee is the first direct call that receives request data (the
        IRP, the stack location, a buffer, a length or the code); without one, the
        first direct call that is neither a CRT/tracing helper (see
        :func:`is_helper_callee`) nor shaped like an anonymous ``memset(&x, 0, n)``.
        Helpers are never chosen, so ``None`` means no plausible handling callee.
        """
        if not isinstance(body, ILExpr):
            return None, None, None
        if self.branch_budget <= 0:  # the shared sub-traversal budget is spent: facts unknown
            return body.address or None, None, None
        limit = min(_MAX_SUBTREE_NODES, self.branch_budget)
        sub = _Collector(self.ps, self.flow.clone(), strict=self.strict, wdf_calls=self.wdf_calls,
                         max_results=64, mapping=False)
        sub.deltas = dict(self.deltas)
        with_data: Optional[int] = None
        plain: Optional[int] = None
        check = self.check
        visited = 0
        try:
            for node, address, post in _traverse([body], limit):
                if not post:
                    visited += 1
                    if check is not None and visited % _CHECK_INTERVAL == 0:
                        check()
                if not post and with_data is None and node.op in CALL_OPS:
                    target = _direct_target(node, self.ps)
                    dest = strip_wrappers(node.get("dest"))
                    if target is not None and dest.op == "CONST_PTR" and not is_helper_callee(_node_name(dest)):
                        params = _params(node)
                        if any(sub.flow.label(param) is not None for param in params):
                            with_data = target
                        elif plain is None and not _zero_fill_shape(sub.flow, dest, params):
                            plain = target
                sub.visit(node, address, post)
        except _Truncated:
            if limit < _MAX_SUBTREE_NODES:  # cut short by the shared budget, not the subtree cap
                self.branch_budget = 0
                return body.address or None, None, None
            # The branch is larger than the subtree cap: what was not visited may hold the length
            # check or the probe, so its facts are unknown (never reported as complete). A callee
            # that receives request data is the first one in traversal order, so it stays valid.
            self.capped = True
            return body.address or None, with_data, None
        finally:
            self.branch_budget -= visited
        callee = with_data if with_data is not None else plain
        facts = BranchFacts(
            input_length_checks=tuple(sorted(sub.in_checks))[:16],
            output_length_checks=tuple(sorted(sub.out_checks))[:16],
            probes=tuple(sorted(sub.names & set(PROBE_CALLS)))[:8],
            uses_system_buffer=sub.flags.get("system", False),
            uses_user_pointer=bool(sub.sources) or sub.flags.get("type3", False) or sub.flags.get("user", False),
            copies_with_user_length=sub.flags.get("copy_len", False),
        )
        handler = body.address or None
        return handler, callee, facts

    def on_switch(self, node: ILExpr, address: int) -> None:
        condition = node.get("condition")
        label = self.flow.label(condition)
        delta = _delta_of(condition, self.deltas) or 0
        cases = node.get("cases")
        for case in cases if isinstance(cases, tuple) else ():
            if not isinstance(case, ILExpr) or case.op != "CASE":
                continue
            values = case.get("values")
            keys: List[Tuple[int, int]] = []
            for item in values if isinstance(values, tuple) else ():
                constant = const_value(strip_wrappers(item))
                if constant is None:
                    continue
                where = case.address or address
                decoded = label.decode(constant) if label is not None else None
                if decoded is not None and decoded[0] == "full":
                    self._add(decoded[1], where, "case", True)
                    keys.append((decoded[1], where))
                elif decoded is not None:
                    self._partial(decoded[0], decoded[1], where)
                    if decoded[0] == "function":
                        self._add(decoded[1], where, "function", True)
                        keys.append((decoded[1], where))
                else:
                    folded = _fold(constant + delta, _operand_size(item))
                    self._add(folded, where, "case", False)
                    if folded is not None:
                        keys.append((folded, where))
            if keys and self.mapping:
                info = self._branch_info(case.get("body"))
                for key in keys:
                    self.branches.setdefault(key, info)

    def on_if(self, node: ILExpr, address: int) -> None:
        if not self.mapping:
            return
        condition = strip_wrappers(node.get("condition"))
        if not isinstance(condition, ILExpr):
            return
        if condition.op in CMP_EQ_OPS:
            op = condition.op
            keys = tuple((value, condition.address or address) for value, context, _ in
                         self._cmp_values(condition, condition.address or address) if context == "cmp")
        elif condition.op == "OR":  # HLIL ``code == A || code == B``: both codes reach the true branch
            op = "CMP_E"
            keys = tuple((value, cmp.address or address) for cmp in _or_terms(condition)
                         for value, context, _ in self._cmp_values(cmp, cmp.address or address) if context == "cmp")
        else:
            var = var_of(condition)
            if var is None or var.ident not in self.cond_vars:
                return
            op, keys = self.cond_vars[var.ident]
        if not keys:
            return
        branch = node.get("true") if op == "CMP_E" else node.get("false")
        if isinstance(branch, ILExpr):
            info = self._branch_info(branch)
        else:
            target_key = "true_address" if op == "CMP_E" else "false_address"
            target = node.get(target_key)
            info = (target if isinstance(target, int) and not isinstance(target, bool) and target > 0 else None,
                    None, None)
        for key in keys:
            self.branches.setdefault(key, info)

    # -------------------------------------------------------------- memory
    def on_read(self, node: ILExpr, address: int) -> None:
        label = self.flow.label(node)
        if label is not None:
            kind = label.kind
            if kind == K_USER_BUFFER:
                self._flag("user")
                self._source(K_USER_BUFFER, address)
            elif kind == K_TYPE3:
                self._flag("type3")
                self._source(K_TYPE3, address)
            elif kind == K_SYSTEM_BUFFER:
                self._flag("system")
            elif kind == K_MDL:
                self._flag("mdl")
            elif kind == K_CODE:
                self._flag("code")
            elif kind == K_REQUESTOR_MODE:
                self._flag("mode")
        target = memory_target(node)
        if target is not None:
            base_label = self.flow.label(target[0])
            if base_label is not None and base_label.kind in _SOURCE_ON_USE:
                self._source(base_label.kind, address)
            if base_label is not None and base_label.kind == K_SYSTEM_BUFFER:
                self._flag("system")

    def on_store(self, target_node: ILExpr, src: Any, address: int) -> None:
        target = memory_target(target_node)
        if target is None:
            return
        base_label = self.flow.label(target[0])
        if base_label is None:
            return
        if base_label.kind in _SOURCE_ON_USE:
            self._source(base_label.kind, address)
        elif base_label.kind == K_SYSTEM_BUFFER:
            self._flag("system")
        elif base_label.kind == K_IRP and target[1] == self.flow.irp.irp_io_status_information:
            src_label = self.flow.label(src)
            if src_label is not None and src_label.kind in LENGTH_KINDS:
                self._flag("info_len")

    # ---------------------------------------------------------------- calls
    def on_call(self, node: ILExpr, address: int) -> None:
        flow = self.flow
        name = _call_name(node, self.wdf_calls)
        params = _params(node)
        labels = [flow.label(param) for param in params]
        effects: List[Tuple[Any, ...]] = []
        if name:
            self.names.add(name)
        if name in PROBE_CALLS:
            self._flag("probe")
            if name in RAISING_PROBES:
                self.probe_sites.add(address)
            index = PROBE_CALLS[name]
            if index is not None and index < len(labels) and labels[index] is not None:
                self.probed.add(labels[index].kind)
        if name in _PREVIOUS_MODE:
            self._flag("mode")
        if name in _ZERO_MIN_SIZE and len(params) > 2 and flow.constant(params[2]) == 0:
            self.zero_min.add(name)
        copy = COPY_ROUTINES.get(name)
        if copy is not None:
            dest_i, src_i, size_i = copy
            size_label = labels[size_i] if size_i < len(labels) else None
            if size_label is not None and size_label.kind in LENGTH_KINDS:
                self._flag("copy_len")
        target = _direct_target(node, self.ps)
        is_direct = target is not None and strip_wrappers(node.get("dest")).op == "CONST_PTR"
        if target is not None:
            self.callees.add(target)
        for index, label in enumerate(labels):
            if label is None:
                continue
            if is_direct and target is not None:
                self.flows.setdefault((target, index), ParamFlow(target, index, label, address))
            elif label.kind in _SOURCE_ON_USE and name not in PROBE_CALLS:
                self._source(label.kind, address)  # handed to an import / indirect call
        if name == "WdfRequestWdmGetIrp":
            effects.append(("output", Label(K_IRP)))
        elif name == "WdfRequestGetParameters" and len(params) > 2:
            base = flow.stack_address(params[2])
            if base is not None:
                wdf = flow.wdf
                effects.append(("stack", base + wdf.io_control_code, Label(K_CODE)))
                effects.append(("stack", base + wdf.type3_input_buffer, Label(K_TYPE3)))
                effects.append(("stack", base + wdf.input_buffer_length, Label(K_IN_LEN)))
                effects.append(("stack", base + wdf.output_buffer_length, Label(K_OUT_LEN)))
        for index, kind in _WDF_OUT_PARAMS.get(name, ()):
            if index < len(params):
                slot = flow.stack_address(params[index])
                if slot is not None:
                    effects.append(("stack", slot, Label(kind)))
        self.pending[id(node)] = tuple(effects)

    def after_call(self, node: ILExpr) -> None:
        output = node.get("output")
        outputs = [v for v in output if isinstance(v, ILVar)] if isinstance(output, tuple) else []
        for var in outputs:
            self.flow.kill(var)
            self.deltas.pop(var.ident, None)
        for effect in self.pending.pop(id(node), ()):
            if effect[0] == "output":
                for var in outputs:
                    if var.kind == "stack":
                        self.flow.stack[var.storage] = effect[1]
                    else:
                        self.flow.labels[var.ident] = effect[1]
            else:
                self.flow.stack[effect[1]] = effect[2]

    # ----------------------------------------------------------- assignments
    def on_assign(self, node: ILExpr, address: int) -> None:
        src = node.get("src")
        stripped = strip_wrappers(src)
        if isinstance(stripped, ILExpr) and stripped.op in ("SUB", "ADD"):
            self._arith(stripped, address)
            self.folded.add(id(stripped))
        dest = node.get("dest")
        if node.op == "ASSIGN" and isinstance(dest, ILExpr) and (dest.op in LOAD_OPS or dest.op == "STRUCT_FIELD"):
            self.on_store(dest, src, address)  # HLIL *(p + k) = v
        target = _assignment_target(node)
        cond: Optional[Tuple[str, Tuple[Tuple[int, int], ...]]] = None
        if target is not None and isinstance(stripped, ILExpr) and stripped.op in CMP_EQ_OPS:
            where = stripped.address or address
            keys = tuple((value, where) for value, context, _ in self._cmp_values(stripped, where)
                         if context == "cmp")
            if keys:
                cond = (stripped.op, keys)
        delta = _delta_of(src, self.deltas) if target is not None else None
        self.pending[id(node)] = (target, delta, cond)

    def after_assign(self, node: ILExpr) -> None:
        target, delta, cond = self.pending.pop(id(node), (None, None, None))
        dests: List[ILVar] = []
        dest = node.get("dest")
        if isinstance(dest, ILVar):
            dests.append(dest)
        elif isinstance(dest, tuple):
            dests.extend(v for v in dest if isinstance(v, ILVar))
        elif node.op == "ASSIGN":
            var = var_of(dest)
            if var is not None:
                dests.append(var)
        for key in ("high", "low"):
            extra = node.get(key)
            if isinstance(extra, ILVar):
                dests.append(extra)
        offset = node.get("offset", 0)
        if isinstance(offset, bool) or not isinstance(offset, int):
            offset = 0
        op = "SET_VAR" if node.op in ("VAR_INIT", "ASSIGN") else node.op
        if len(dests) > 1:
            op = "SET_VAR_SPLIT"  # several destinations: none receives the whole value
        for var in dests:
            self.flow.define(var, node.get("src"), op, offset)
            self.cond_vars.pop(var.ident, None)
        if target is not None:
            if delta is None:
                self.deltas.pop(target.ident, None)
            else:
                self.deltas[target.ident] = delta
            if cond is not None:
                self.cond_vars[target.ident] = cond

    def _arith(self, node: ILExpr, address: int) -> None:
        label = self.flow.label(node)
        if label is not None and label.kind == K_CODE and label.is_plain and label.delta:
            self._add(label.delta, address, "sub", True)
            return
        delta = _delta_of(node, self.deltas)
        if delta is not None and delta != 0:
            self._add(_fold(delta, _operand_size(node.get("right"), node.get("left"), node)), address, "sub",
                      False, must_be_strict=True)

    # ---------------------------------------------------------------- visit
    def visit(self, node: ILExpr, address: int, post: bool) -> None:
        op = node.op
        if post:
            if op in CALL_OPS:
                self.after_call(node)
            elif op == "INTRINSIC":
                output = node.get("output")
                for var in output if isinstance(output, tuple) else ():
                    if isinstance(var, ILVar):
                        self.flow.kill(var)
                        self.deltas.pop(var.ident, None)
            else:
                self.after_assign(node)
            return
        if op in ASSIGN_OPS:
            self.on_assign(node, address)
        elif op in CALL_OPS:
            self.on_call(node, address)
        elif op == "INTRINSIC":
            name = node.get("intrinsic")
            if isinstance(name, str) and name:
                self.intrinsics.add(name[:64])
        elif op in CONST_OPS:
            name = node.get("name")
            if isinstance(name, str) and name:
                normalized = normalize_import_name(name)
                if normalized:
                    self.names.add(normalized)
        elif op in LOAD_OPS or op == "STRUCT_FIELD":
            self.on_read(node, address)
        elif op in STORE_OPS:
            self.on_store(node, node.get("src"), address)
        elif op in CMP_OPS:
            self.on_cmp(node, address)
        elif op == "SWITCH":
            self.on_switch(node, address)
        elif op == "IF":
            self.on_if(node, address)
        elif op in ("SUB", "ADD") and id(node) not in self.folded:
            self._arith(node, address)
        elif op in ("VAR", "VAR_SSA", "VAR_FIELD"):
            label = self.flow.label(node)
            if label is not None:
                if label.kind == K_SYSTEM_BUFFER:
                    self._flag("system")
                elif label.kind == K_TYPE3:
                    self._flag("type3")
                    self._source(K_TYPE3, address)
                elif label.kind == K_USER_BUFFER:
                    self._flag("user")
                    self._source(K_USER_BUFFER, address)
                elif label.kind == K_CODE:
                    self._flag("code")

    # -------------------------------------------------------------- finish
    def finish_tables(self) -> Tuple[TableRef, ...]:
        refs = []
        for (address, _), (base, stride, offset, induction) in sorted(self.tables.items()):
            if not stride and induction is not None:
                stride = self.flow.increments.get(induction, 0)
            refs.append(TableRef(address, base, stride, offset))
        return tuple(refs)


def analyze_function(
    fn: Any,
    pointer_size: int = 8,
    seeds: Optional[Mapping[int, Label]] = None,
    *,
    strict: bool = True,
    wdf_calls: Optional[Mapping[int, str]] = None,
    max_results: int = _MAX_RESULTS,
    max_nodes: int = MAX_TRAVERSAL_NODES,
    check: Optional[Callable[[], None]] = None,
) -> FunctionAnalysis:
    """Analyse one function (an :class:`ILFunction`, an expression or an iterable of
    expressions) whose parameters carry ``seeds`` (``{param index: Label}``).

    ``wdf_calls`` maps call addresses to resolved KMDF function names. ``check`` is called
    every :data:`_CHECK_INTERVAL` visited nodes (including the per-branch sub-traversals) and
    may raise to cancel. The sub-traversals of all branches share a budget of ``max_nodes``
    nodes; once it is spent, further branches are recorded without callee and facts.
    """
    params: Tuple[ILVar, ...] = ()
    start = 0
    if isinstance(fn, ILFunction):
        roots: List[ILExpr] = list(fn.body)
        params, start = fn.params, fn.start
    elif isinstance(fn, ILExpr):
        roots = [fn]
    else:
        roots = [node for node in fn if isinstance(node, ILExpr)] if isinstance(fn, (list, tuple)) else []
    flow = _Flow(pointer_size)
    for index, label in (seeds or {}).items():
        if (isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(params)
                and isinstance(label, Label)):
            var = params[index]
            if var.kind == "stack":
                flow.stack[var.storage] = label
            else:
                flow.labels[var.ident] = label
    collector = _Collector(pointer_size, flow, strict=strict, wdf_calls=dict(wdf_calls or {}),
                           max_results=max_results)
    collector.check = check
    collector.branch_budget = max(0, max_nodes)
    try:
        countdown = _CHECK_INTERVAL
        for node, address, post in _traverse(roots, max_nodes):
            if check is not None:
                countdown -= 1
                if countdown <= 0:
                    countdown = _CHECK_INTERVAL
                    check()
            collector.visit(node, address, post)
    except _Truncated:
        collector.truncated = True
    flags = collector.flags
    facts = HandlerFacts(
        reads_user_buffer=flags.get("user", False),
        reads_type3_input_buffer=flags.get("type3", False),
        reads_system_buffer=flags.get("system", False),
        reads_mdl_address=flags.get("mdl", False),
        reads_io_control_code=flags.get("code", False),
        referenced_names=frozenset(collector.names),
        compares_input_length=flags.get("in_cmp", False),
        compares_output_length=flags.get("out_cmp", False),
        copies_with_user_length=flags.get("copy_len", False),
        information_from_length=flags.get("info_len", False),
        mdl_null_checked=flags.get("mdl_null", False),
        checks_requestor_mode=flags.get("mode", False),
        inline_probe=flags.get("inline_probe", False),
        probed_kinds=frozenset(collector.probed),
        user_pointer_sources=frozenset(collector.sources),
        intrinsics=frozenset(collector.intrinsics),
        probe_sites=frozenset(collector.probe_sites),
        zero_min_size_retrievals=frozenset(collector.zero_min),
    )
    candidates = []
    for key in sorted(collector.results):
        use = collector.results[key]
        info = collector.branches.get((use.value, use.address))
        if info is not None:
            use = replace(use, handler=info[0], callee=info[1], branch=info[2])
        candidates.append(use)
    return FunctionAnalysis(
        start=start,
        facts=facts,
        candidates=tuple(candidates),
        partials=tuple(collector.partials[k] for k in sorted(collector.partials)),
        tables=collector.finish_tables(),
        flows=tuple(collector.flows[k] for k in sorted(collector.flows)),
        callees=tuple(sorted(collector.callees)),
        sources=tuple(sorted(collector.sources.items())),
        local_probe=bool(flags.get("probe") or flags.get("inline_probe")),
        truncated=collector.truncated,
        capped=collector.capped,
    )
