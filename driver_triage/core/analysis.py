"""Driver analyses over :mod:`.il` trees.

All algorithms are flow-insensitive, single-pass scans over the statements of a
function in program order with simple "kill on reassignment" tracking.  They are
deliberately conservative: anything that cannot be resolved is ignored rather
than guessed.  Request data flow inside IOCTL handlers lives in :mod:`.flow`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .dispatch import IRP_MJ_MAXIMUM_FUNCTION, DriverObjectStore, driver_object_layout
from .flow import K_IRP, ConstantUse, HandlerFacts, Label, analyze_function, normalize_import_name
from .il import (
    CALL_OPS,
    ILExpr,
    ILFunction,
    ILVar,
    const_value,
    decompose_address,
    strip_wrappers,
    var_of,
    walk,
)
from .wdf import WDF_FUNCTION_TABLE, callback_sources

__all__ = [
    "AliasCall", "StoreScan", "GlobalStore", "scan_driver_object_stores", "WdfCall", "scan_wdf_calls",
    "CallbackHit", "CallbackHits", "resolve_wdf_callbacks", "wdf_request_dispatch_types", "ConstantUse",
    "collect_ioctl_candidates", "HandlerFacts", "analyze_handler", "normalize_import_name", "direct_callees",
    "MAX_STATEMENTS", "MIN_CODE_ADDRESS", "MIN_DATA_ADDRESS", "ZERO_FILL_ROUTINES", "WDF_REQUEST_TYPE_NAMES",
]

MAX_STATEMENTS = 250_000
#: Callback/handler candidates below this value are structure sizes or flags, not code.
MIN_CODE_ADDRESS = 0x1000
#: Constant bases below this value are offsets or flags rather than global addresses.
MIN_DATA_ADDRESS = 0x10000
#: name -> (destination index, length index) of routines that zero or fill memory.
ZERO_FILL_ROUTINES: Mapping[str, Tuple[int, int]] = {
    "memset": (0, 2), "RtlZeroMemory": (0, 1), "RtlSecureZeroMemory": (0, 1), "RtlFillMemory": (0, 1),
}
#: ``WDF_REQUEST_TYPE`` values that carry control codes (wdfrequest.h).
WDF_REQUEST_TYPE_NAMES: Mapping[int, str] = {
    0x0D: "WdfRequestTypeFileSystemControl", 0x0E: "WdfRequestTypeDeviceControl",
    0x0F: "WdfRequestTypeDeviceControlInternal",
}
_ASSIGN_OPS = frozenset({"SET_VAR", "SET_VAR_FIELD", "SET_VAR_SPLIT", "SET_VAR_ALIASED", "SET_VAR_ALIASED_FIELD"})
_LOAD_OPS = frozenset({"LOAD", "LOAD_STRUCT"})
_MAX_GLOBAL_STORES = 4096
#: Distinct stack slots :func:`resolve_wdf_callbacks` tracks (like ``scan_driver_object_stores``' stack map).
_MAX_STACK_SLOTS = 4096


def _statements(fn: ILFunction) -> Sequence[ILExpr]:
    if not isinstance(fn, ILFunction):
        raise TypeError("expected ILFunction")
    return fn.body[:MAX_STATEMENTS]


def _written_vars(stmt: ILExpr) -> List[ILVar]:
    """Variables (re)defined by ``stmt``."""
    written: List[ILVar] = []
    if stmt.op in _ASSIGN_OPS:
        dest = stmt.get("dest")
        if isinstance(dest, ILVar):
            written.append(dest)
        elif isinstance(dest, tuple):
            written.extend(v for v in dest if isinstance(v, ILVar))
        for key in ("high", "low"):
            extra = stmt.get(key)
            if isinstance(extra, ILVar):
                written.append(extra)
    elif stmt.op in CALL_OPS or stmt.op == "INTRINSIC":
        output = stmt.get("output")
        if isinstance(output, tuple):
            written.extend(v for v in output if isinstance(v, ILVar))
    return written


def _mask_pointer(value: int, pointer_size: int) -> int:
    return value & ((1 << (8 * pointer_size)) - 1)


def _resolve_value(expr: Any, consts: Mapping[str, int]) -> Optional[int]:
    """Constant value of ``expr`` (directly, or via a variable holding a constant)."""
    expr = strip_wrappers(expr)
    value = const_value(expr)
    if value is not None:
        return value
    var = var_of(expr)
    if var is not None:
        return consts.get(var.ident)
    return None


def _memory_target(node: Any) -> Optional[Tuple[Any, int]]:
    """``(base, offset)`` addressed by a LOAD/LOAD_STRUCT/STORE/STORE_STRUCT node."""
    if not isinstance(node, ILExpr):
        return None
    if node.op in ("LOAD", "STORE"):
        address = node.get("src") if node.op == "LOAD" else node.get("dest")
        return decompose_address(address)
    if node.op in ("LOAD_STRUCT", "STORE_STRUCT"):
        address = node.get("src") if node.op == "LOAD_STRUCT" else node.get("dest")
        extra = node.get("offset", 0)
        if isinstance(extra, bool) or not isinstance(extra, int):
            return None
        split = decompose_address(address)
        if split is None:
            return None
        return split[0], split[1] + extra
    return None


def _loads_field_of(expr: Any, aliases: Iterable[str], field_offset: int) -> bool:
    expr = strip_wrappers(expr)
    if not isinstance(expr, ILExpr) or expr.op not in _LOAD_OPS:
        return False
    target = _memory_target(expr)
    if target is None:
        return False
    var = var_of(target[0])
    return var is not None and var.ident in aliases and target[1] == field_offset


def _call_name(stmt: ILExpr) -> str:
    dest = strip_wrappers(stmt.get("dest"))
    if isinstance(dest, ILExpr):
        name = normalize_import_name(dest.get("name"))
        if name:
            return name
        if dest.op in _LOAD_OPS:
            target = _memory_target(dest)
            if target is not None and target[1] == 0 and isinstance(target[0], ILExpr):
                return normalize_import_name(target[0].get("name"))
    return ""


# ----------------------------------------------------------------- DRIVER_OBJECT stores


@dataclass(frozen=True)
class AliasCall:
    """A direct call that passes the tracked pointer as ``params[param_index]``."""

    target: int
    param_index: int
    address: int


@dataclass(frozen=True)
class GlobalStore:
    """A constant stored to a fixed (global) address, e.g. a static ``FAST_IO_DISPATCH`` member."""

    address: int
    value: int
    store_address: int


@dataclass(frozen=True)
class StoreScan:
    """Result of :func:`scan_driver_object_stores`.

    ``events`` interleaves stores and alias-passing calls in program order so a
    caller can splice the stores made by callees at the right position.
    ``global_stores`` lists constant stores to fixed addresses and
    ``fast_io_fields`` the ``(offset, value)`` stores made through the pointer
    assigned to ``DriverObject->FastIoDispatch`` (for example a pool allocation).
    ``dropped_global_stores`` counts the constant global stores left out of
    ``global_stores`` because the list reached its cap.
    """

    stores: Tuple[DriverObjectStore, ...] = ()
    calls: Tuple[AliasCall, ...] = ()
    events: Tuple[Any, ...] = ()
    global_stores: Tuple[GlobalStore, ...] = ()
    fast_io_fields: Tuple[Tuple[int, int], ...] = ()
    dropped_global_stores: int = 0


def _scaled_index(term: Any, scaled: Mapping[str, int]) -> Optional[int]:
    """Scale of ``i * k`` / ``i << n`` or of a variable holding such a product."""
    node = strip_wrappers(term)
    var = var_of(node)
    if var is not None:
        return scaled.get(var.ident)
    if not isinstance(node, ILExpr) or node.op not in ("MUL", "LSL"):
        return None
    left, right = strip_wrappers(node.get("left")), strip_wrappers(node.get("right"))
    amount, other = const_value(right), left
    if amount is None:
        amount, other = const_value(left), right
    if amount is None or var_of(other) is None:
        return None
    if node.op == "LSL":
        return 1 << amount if 0 <= amount < 8 else None
    return amount


def _flatten_add(expr: Any, out: List[Any], depth: int = 0) -> None:
    node = strip_wrappers(expr)
    if isinstance(node, ILExpr) and node.op == "ADD" and depth < 8:
        _flatten_add(node.get("left"), out, depth + 1)
        _flatten_add(node.get("right"), out, depth + 1)
    else:
        out.append(node)


def _offset_from(expr: Any, table: Mapping[str, int]) -> Optional[int]:
    """Offset of ``expr`` relative to the object tracked in ``table`` (``var -> offset``)."""
    split = decompose_address(strip_wrappers(expr))
    if split is None:
        return None
    var = var_of(split[0])
    if var is None or var.ident not in table:
        return None
    return table[var.ident] + split[1]


def scan_driver_object_stores(fn: ILFunction, param_index: int = 0, pointer_size: int = 8) -> StoreScan:
    """Find constant stores through ``fn.params[param_index]`` (a ``PDRIVER_OBJECT``).

    Tracks copies of the pointer and derived pointers (``p = DriverObject + 0x70``),
    ``DriverObject->DriverExtension`` loads (for ``AddDevice``) and registers
    holding function-pointer constants.  A store through a scaled index
    (``MajorFunction[i] = X``) or through an induction pointer advanced by the
    pointer size (``*p = X; p += 8``, which is also how ``rep stos`` is lifted)
    becomes a *fill* store covering every ``MajorFunction`` slot.  Direct calls
    receiving the pointer are returned so callers can follow them.
    """
    layout = driver_object_layout(pointer_size)
    statements = _statements(fn)
    if isinstance(param_index, bool) or not isinstance(param_index, int):
        return StoreScan()
    if not 0 <= param_index < len(fn.params):
        return StoreScan()
    mf_start = layout.major_function
    mf_end = mf_start + (IRP_MJ_MAXIMUM_FUNCTION + 1) * pointer_size
    aliases: Dict[str, int] = {fn.params[param_index].ident: 0}
    ext_aliases: Dict[str, int] = {}
    consts: Dict[str, int] = {}
    scaled: Dict[str, int] = {}
    last_value: Dict[str, int] = {}
    var_tables: Dict[str, Dict[int, int]] = {}
    fast_io: Optional[Dict[int, int]] = None
    stack_mem: Dict[int, int] = {}          # constants stored into stack variables
    addr_vars: Dict[str, int] = {}          # variables holding &stack_variable
    fast_io_stack: Optional[int] = None     # FastIoDispatch = &stack_structure
    stores: List[DriverObjectStore] = []
    calls: Dict[Tuple[int, int], AliasCall] = {}
    events: List[Any] = []
    global_stores: List[GlobalStore] = []
    dropped = [0]  # constant global stores refused by the cap
    ext_offset = layout.offset_of("DriverExtension")
    fast_io_offset = layout.offset_of("FastIoDispatch")

    def forget(ident: str) -> None:
        for table in (aliases, ext_aliases, consts, scaled, last_value, var_tables):
            table.pop(ident, None)  # type: ignore[attr-defined]

    def add_global(address: int, value: int, where: int) -> None:
        if len(global_stores) < _MAX_GLOBAL_STORES:
            global_stores.append(GlobalStore(_mask_pointer(address, pointer_size), value, where))
        else:
            dropped[0] += 1

    for stmt in statements:
        op = stmt.op
        if op in ("SET_VAR", "SET_VAR_FIELD") and isinstance(stmt.get("dest"), ILVar):
            dest = stmt.get("dest")
            if dest.kind == "stack" and len(stack_mem) < 4096:
                extra = stmt.get("offset", 0) if op == "SET_VAR_FIELD" else 0
                if isinstance(extra, int) and not isinstance(extra, bool):
                    stored = _resolve_value(stmt.get("src"), consts)
                    if stored is None:
                        stack_mem.pop(dest.storage + extra, None)
                    else:
                        stack_mem[dest.storage + extra] = _mask_pointer(stored, pointer_size)
            addr_vars.pop(dest.ident, None)
            pointer = _stack_address(stmt.get("src"), addr_vars) if op == "SET_VAR" else None
            if pointer is not None:
                addr_vars[dest.ident] = pointer
        if op == "SET_VAR":
            dest = stmt.get("dest")
            src = stmt.get("src")
            if not isinstance(dest, ILVar):
                continue
            alias = _offset_from(src, aliases)
            ext = _offset_from(src, ext_aliases)
            if ext is None and _loads_field_of(src, [k for k, v in aliases.items() if v == 0], ext_offset):
                ext = 0
            value = _resolve_value(src, consts)
            scale = _scaled_index(src, scaled) if var_of(src) is None else None
            split = decompose_address(strip_wrappers(src))
            source_var = var_of(split[0]) if split is not None else None
            step = split[1] if split is not None and source_var is not None and source_var.ident == dest.ident \
                else None
            previous_alias = aliases.get(dest.ident)
            previous_value = last_value.get(dest.ident)
            forget(dest.ident)
            if alias is not None:
                aliases[dest.ident] = alias
                if (step == pointer_size and previous_alias is not None and previous_value is not None
                        and mf_start <= previous_alias < mf_end):
                    fill = DriverObjectStore(mf_start, previous_value, stmt.address, fill=True)
                    stores.append(fill)
                    events.append(fill)
            elif ext is not None:
                ext_aliases[dest.ident] = ext
            elif value is not None:
                consts[dest.ident] = value
            elif scale is not None:
                scaled[dest.ident] = scale
            continue
        if op in ("STORE", "STORE_STRUCT"):
            target = _memory_target(stmt)
            if target is None:
                continue
            base_expr, offset = target
            base_var = var_of(base_expr)
            value = _resolve_value(stmt.get("src"), consts)
            if value is None:
                src_var = var_of(stmt.get("src"))
                if base_var is not None and aliases.get(base_var.ident, -1) + offset == fast_io_offset:
                    slot = _stack_address(stmt.get("src"), addr_vars)
                    if slot is not None:
                        fast_io_stack = slot
                    elif src_var is not None:
                        fast_io = var_tables.setdefault(src_var.ident, {})
                continue
            value = _mask_pointer(value, pointer_size)
            if value == 0:
                continue
            store: Optional[DriverObjectStore] = None
            if base_var is not None and base_var.ident in aliases:
                store = DriverObjectStore(aliases[base_var.ident] + offset, value, stmt.address)
                last_value[base_var.ident] = value
            elif base_var is not None and base_var.ident in ext_aliases:
                store = DriverObjectStore(ext_aliases[base_var.ident] + offset, value, stmt.address,
                                          via_extension=True)
            elif base_var is not None and consts.get(base_var.ident, 0) >= MIN_DATA_ADDRESS:
                add_global(consts[base_var.ident] + offset, value, stmt.address)
            elif base_var is not None:
                table = var_tables.setdefault(base_var.ident, {})
                if len(table) < 256:
                    table[offset] = value
            else:
                address = const_value(strip_wrappers(base_expr))
                if address is not None:
                    if address >= MIN_DATA_ADDRESS:
                        add_global(address + offset, value, stmt.address)
                else:
                    terms: List[Any] = []
                    _flatten_add(base_expr, terms)
                    alias_terms = [t for t in terms if var_of(t) is not None and var_of(t).ident in aliases]
                    scale_terms = [t for t in terms if _scaled_index(t, scaled) == pointer_size]
                    constants = [c for c in (const_value(t) for t in terms) if c is not None]
                    if len(alias_terms) == 1 and len(scale_terms) == 1 and len(terms) == 2 + len(constants):
                        alias_var = var_of(alias_terms[0])
                        total = aliases[alias_var.ident] + offset + sum(constants)  # type: ignore[union-attr]
                        if mf_start <= total < mf_end:
                            store = DriverObjectStore(mf_start, value, stmt.address, fill=True)
            if store is not None:
                stores.append(store)
                events.append(store)
            continue
        if op in CALL_OPS:
            callee = const_value(strip_wrappers(stmt.get("dest")))
            params = stmt.get("params")
            if callee is not None and isinstance(params, tuple):
                for index, param in enumerate(params):
                    var = var_of(param)
                    if var is not None and aliases.get(var.ident) == 0:
                        call = AliasCall(_mask_pointer(callee, pointer_size), index, stmt.address)
                        calls.setdefault((call.target, index), call)
                        events.append(call)
        for var in _written_vars(stmt):
            forget(var.ident)
            if stmt.op != "SET_VAR_FIELD":
                addr_vars.pop(var.ident, None)
    if not fast_io and fast_io_stack is not None:
        fast_io = {k - fast_io_stack: v for k, v in stack_mem.items() if 0 <= k - fast_io_stack < 0x100}
    return StoreScan(tuple(stores), tuple(calls[key] for key in sorted(calls)), tuple(events),
                     tuple(global_stores), tuple(sorted(fast_io.items())) if fast_io else (), dropped[0])


# ----------------------------------------------------------------------- KMDF calls


@dataclass(frozen=True)
class WdfCall:
    """A call through the KMDF function table (``params[0]`` is ``WdfDriverGlobals``)."""

    address: int
    index: int
    name: str
    params: Tuple[Any, ...]
    statement_index: int


def _is_table_load(expr: Any, table_va: int) -> bool:
    expr = strip_wrappers(expr)
    if not isinstance(expr, ILExpr) or expr.op not in _LOAD_OPS:
        return False
    target = _memory_target(expr)
    if target is None or target[1] != 0:
        return False
    return const_value(strip_wrappers(target[0])) == table_va


def _table_entry_index(expr: Any, table_va: int, table_vars: Set[str], pointer_size: int) -> Optional[int]:
    expr = strip_wrappers(expr)
    if not isinstance(expr, ILExpr) or expr.op not in _LOAD_OPS:
        return None
    target = _memory_target(expr)
    if target is None:
        return None
    base, offset = target
    var = var_of(base)
    if not ((var is not None and var.ident in table_vars) or _is_table_load(base, table_va)):
        return None
    if offset < 0 or offset % pointer_size:
        return None
    return offset // pointer_size


def _is_guard_dispatch(expr: Any, guard_targets: FrozenSet[int]) -> bool:
    if not guard_targets:
        return False
    expr = strip_wrappers(expr)
    value = const_value(expr)
    if value is not None:
        return value in guard_targets
    if isinstance(expr, ILExpr) and expr.op in _LOAD_OPS:
        target = _memory_target(expr)
        if target is not None and target[1] == 0:
            inner = const_value(strip_wrappers(target[0]))
            return inner is not None and inner in guard_targets
    return False


def scan_wdf_calls(
    fn: ILFunction,
    table_va: int,
    pointer_size: int = 8,
    func_count: Optional[int] = None,
    guard_targets: Iterable[int] = (),
) -> Tuple[WdfCall, ...]:
    """Resolve calls of the form ``WdfFunctions[i](...)``.

    ``table_va`` is the address of the client's ``WdfFunctions_01xxx`` pointer
    variable (``WDF_BIND_INFO.FuncTable``).  ``guard_targets`` are addresses of
    Control Flow Guard dispatch thunks/pointers; for such calls the most recently
    loaded table entry is assumed to be the real target.
    """
    driver_object_layout(pointer_size)  # validates pointer_size
    guards = frozenset(g for g in guard_targets if isinstance(g, int) and not isinstance(g, bool))
    table_vars: Set[str] = set()
    fn_vars: Dict[str, int] = {}
    last_entry: Optional[int] = None
    results: List[WdfCall] = []
    for position, stmt in enumerate(_statements(fn)):
        if stmt.op == "SET_VAR":
            dest = stmt.get("dest")
            src = stmt.get("src")
            if not isinstance(dest, ILVar):
                continue
            source_var = var_of(src)
            holds_table = _is_table_load(src, table_va) or (source_var is not None and source_var.ident in table_vars)
            entry = _table_entry_index(src, table_va, table_vars, pointer_size)
            if entry is None and source_var is not None:
                entry = fn_vars.get(source_var.ident)
            table_vars.discard(dest.ident)
            fn_vars.pop(dest.ident, None)
            if holds_table:
                table_vars.add(dest.ident)
            elif entry is not None:
                fn_vars[dest.ident] = entry
                last_entry = entry
            continue
        if stmt.op in CALL_OPS:
            dest = stmt.get("dest")
            entry = _table_entry_index(dest, table_va, table_vars, pointer_size)
            if entry is None:
                var = var_of(dest)
                if var is not None:
                    entry = fn_vars.get(var.ident)
            if entry is None and _is_guard_dispatch(dest, guards):
                entry = last_entry
            if entry is not None and (func_count is None or entry < func_count):
                name = WDF_FUNCTION_TABLE.get(entry)
                if name is not None:
                    params = stmt.get("params")
                    results.append(WdfCall(stmt.address, entry, name, params if isinstance(params, tuple) else (), position))
            last_entry = None
        for var in _written_vars(stmt):
            table_vars.discard(var.ident)
            fn_vars.pop(var.ident, None)
    return tuple(results)


@dataclass(frozen=True)
class CallbackHit:
    """A framework callback registered through a KMDF API call.

    ``major`` is the IRP major function a WDM IRP preprocess callback was
    registered for (``None`` for every other callback).
    """

    name: str
    target: int
    source: str
    call_address: int
    major: Optional[int] = None


class CallbackHits(tuple):
    """The :class:`CallbackHit` tuple :func:`resolve_wdf_callbacks` returns.  ``truncated`` is
    ``True`` when the global-store overlay reached its cap, so callbacks of static configs
    written after that point were not resolved (they are left out, never read stale)."""

    truncated: bool = False


def _stack_address(expr: Any, addr_vars: Mapping[str, int]) -> Optional[int]:
    """Stack offset designated by ``&var``, ``&var.field``, a pointer copy, or ``ptr + k``."""
    expr = strip_wrappers(expr)
    if not isinstance(expr, ILExpr):
        return None
    if expr.op in ("ADDRESS_OF", "ADDRESS_OF_FIELD"):
        var = expr.get("src")
        if not isinstance(var, ILVar) or var.kind != "stack":
            return None
        extra = expr.get("offset", 0) if expr.op == "ADDRESS_OF_FIELD" else 0
        if isinstance(extra, bool) or not isinstance(extra, int):
            return None
        return var.storage + extra
    var = var_of(expr)
    if var is not None:
        return addr_vars.get(var.ident)
    if expr.op in ("ADD", "SUB"):
        split = decompose_address(expr)
        if split is not None and split[0] is not expr:
            base = _stack_address(split[0], addr_vars) if split[0] is not None else None
            if base is not None:
                return base + split[1]
    return None


def _store_stack(stack: Dict[int, int], offset: int, size: int, value: Optional[int]) -> None:
    """Record a write of ``size`` bytes at stack ``offset`` (overlapped entries are dropped).

    At most :data:`_MAX_STACK_SLOTS` distinct slots are tracked (an existing slot is
    still updated), so the zero-fill handling stays bounded on crafted functions."""
    width = size if isinstance(size, int) and not isinstance(size, bool) and 0 < size <= 512 else 1
    for key in range(offset, offset + width):
        stack.pop(key, None)
    if value is not None and (offset in stack or len(stack) < _MAX_STACK_SLOTS):
        stack[offset] = value


def _zero_fill(stmt: ILExpr, addr_vars: Mapping[str, int], consts: Mapping[str, int]) -> Optional[Tuple[int, int]]:
    """``(stack offset, length)`` cleared by ``memset``/``RtlZeroMemory``-like calls.

    Unnamed ``f(&local, 0, n)`` calls with a small constant ``n`` are treated as
    ``memset`` as well (statically linked ``memset`` usually has no symbol).
    """
    params = stmt.get("params")
    if not isinstance(params, tuple) or not params:
        return None
    name = _call_name(stmt)
    entry = ZERO_FILL_ROUTINES.get(name)
    direct = isinstance(strip_wrappers(stmt.get("dest")), ILExpr) and strip_wrappers(stmt.get("dest")).op == "CONST_PTR"
    if entry is None and not name and direct and len(params) == 3 and _resolve_value(params[1], consts) == 0:
        entry = (0, 2)
    if entry is None or max(entry) >= len(params):
        return None
    base = _stack_address(params[entry[0]], addr_vars)
    length = _resolve_value(params[entry[1]], consts)
    if base is None or length is None or not 0 < length <= 0x1000:
        return None
    return base, length


def resolve_wdf_callbacks(
    fn: ILFunction,
    calls: Sequence[WdfCall],
    pointer_size: int = 8,
    read_pointer: Optional[Callable[[int], Optional[int]]] = None,
) -> "CallbackHits":
    """Resolve callbacks passed to ``WdfDriverCreate``, ``WdfIoQueueCreate``,
    ``WdfDeviceInitSetFileObjectConfig``, ``WdfDeviceInitSetIoInCallerContextCallback``
    and ``WdfDeviceInitAssignWdmIrpPreprocessCallback``.

    Config structures on the stack are rebuilt from the stores that precede the
    call (``memset``/``RtlZeroMemory`` clears them).  A config passed as a constant
    pointer (a static/global structure) is read through ``read_pointer``
    (``address -> pointer-sized value``), overlaid with constant stores to that
    structure made earlier in the function.
    """
    sources = {source.function: source for source in callback_sources(pointer_size)}
    pending = sorted((c for c in calls if c.name in sources), key=lambda c: (c.statement_index, c.address))
    if not pending:
        return CallbackHits()
    stack: Dict[int, int] = {}
    memory: Dict[int, int] = {}
    #: set once a store to a new global address was refused by the cap: from then on a static
    #: config field that is not tracked may have been overwritten, so it is never read from the file
    overflow = False
    addr_vars: Dict[str, int] = {}
    consts: Dict[str, int] = {}
    hits: List[CallbackHit] = []
    cursor = 0

    def code(value: Optional[int]) -> Optional[int]:
        if value is None:
            return None
        value = _mask_pointer(value, pointer_size)
        return value if value >= MIN_CODE_ADDRESS else None

    for position, stmt in enumerate(_statements(fn)):
        while cursor < len(pending) and pending[cursor].statement_index <= position:
            call = pending[cursor]
            cursor += 1
            source = sources[call.name]
            if source.param_index >= len(call.params):
                continue
            param = call.params[source.param_index]
            if source.direct_name:
                target = code(_resolve_value(param, consts))
                if target is not None:
                    major = None
                    if source.major_param is not None and source.major_param < len(call.params):
                        major = _resolve_value(call.params[source.major_param], consts)
                        if major is not None and not 0 <= major <= IRP_MJ_MAXIMUM_FUNCTION:
                            major = None
                    hits.append(CallbackHit(source.direct_name, target, call.name, call.address, major))
                continue
            base = _stack_address(param, addr_vars)
            if base is not None:
                for field_name, field_offset in source.fields:
                    target = code(stack.get(base + field_offset))
                    if target is not None:
                        hits.append(CallbackHit(field_name, target, call.name, call.address))
                continue
            static = _resolve_value(param, consts)
            if static is None or _mask_pointer(static, pointer_size) < MIN_DATA_ADDRESS:
                continue
            static = _mask_pointer(static, pointer_size)
            for field_name, field_offset in source.fields:
                address = static + field_offset
                value = memory.get(address)
                if value is None and read_pointer is not None and not overflow:
                    try:
                        value = read_pointer(address)
                    except Exception:  # the reader belongs to the caller; never let it break the scan
                        value = None
                target = code(value)
                if target is not None:
                    hits.append(CallbackHit(field_name, target, call.name, call.address))
        if cursor >= len(pending):
            break
        op = stmt.op
        if op in ("SET_VAR", "SET_VAR_FIELD"):
            dest = stmt.get("dest")
            src = stmt.get("src")
            if not isinstance(dest, ILVar):
                continue
            value = _resolve_value(src, consts)
            pointer = _stack_address(src, addr_vars)
            if dest.kind == "stack":
                extra = stmt.get("offset", 0) if op == "SET_VAR_FIELD" else 0
                if isinstance(extra, int) and not isinstance(extra, bool):
                    _store_stack(stack, dest.storage + extra, stmt.size, value)
            consts.pop(dest.ident, None)
            addr_vars.pop(dest.ident, None)
            if op == "SET_VAR":
                if pointer is not None:
                    addr_vars[dest.ident] = pointer
                elif value is not None:
                    consts[dest.ident] = value
            elif value is not None and dest.kind == "register" and stmt.get("offset", 0) == 0:
                consts[dest.ident] = value  # low sub-register write (r9.r9b = 0x1b)
            continue
        if op in ("STORE", "STORE_STRUCT"):
            target = _memory_target(stmt)
            if target is not None:
                base = _stack_address(target[0], addr_vars)
                value = _resolve_value(stmt.get("src"), consts)
                if base is not None:
                    _store_stack(stack, base + target[1], stmt.size, value)
                else:
                    address = _resolve_value(target[0], consts)
                    if address is not None:
                        address = _mask_pointer(address + target[1], pointer_size)
                        # the cap limits new addresses only: a tracked one is always updated or forgotten
                        if value is None:
                            memory.pop(address, None)
                        elif address in memory or len(memory) < _MAX_GLOBAL_STORES:
                            memory[address] = value
                        else:
                            overflow = True
            continue
        if op in CALL_OPS:
            cleared = _zero_fill(stmt, addr_vars, consts)
            if cleared is not None:
                base, length = cleared
                # walk whichever is smaller: the cleared range (at most 0x1000) or the tracked slots
                if length < len(stack):
                    for key in range(base, base + length):
                        stack.pop(key, None)
                else:
                    for key in [k for k in stack if base <= k < base + length]:
                        del stack[key]
        for var in _written_vars(stmt):
            consts.pop(var.ident, None)
            addr_vars.pop(var.ident, None)
    result = CallbackHits(hits)
    result.truncated = overflow
    return result


def wdf_request_dispatch_types(fn: ILFunction, calls: Sequence[WdfCall]) -> Tuple[int, ...]:
    """``WDF_REQUEST_TYPE`` values passed to ``WdfDeviceConfigureRequestDispatching`` in ``fn``."""
    pending = sorted((c for c in calls if c.name == "WdfDeviceConfigureRequestDispatching"),
                     key=lambda c: c.statement_index)
    if not pending:
        return ()
    consts: Dict[str, int] = {}
    found: Set[int] = set()
    cursor = 0
    for position, stmt in enumerate(_statements(fn)):
        while cursor < len(pending) and pending[cursor].statement_index <= position:
            call = pending[cursor]
            cursor += 1
            if len(call.params) > 2:
                value = _resolve_value(call.params[2], consts)
                if value is not None and 0 <= value <= 0xFF:
                    found.add(value)
        if cursor >= len(pending):
            break
        if stmt.op == "SET_VAR" and isinstance(stmt.get("dest"), ILVar):
            dest = stmt.get("dest")
            consts.pop(dest.ident, None)
            value = _resolve_value(stmt.get("src"), consts)
            if value is not None:
                consts[dest.ident] = value
            continue
        for var in _written_vars(stmt):
            consts.pop(var.ident, None)
    return tuple(sorted(found))


# ------------------------------------------------------------------ IOCTL candidates


def collect_ioctl_candidates(
    roots: Any,
    *,
    strict: bool = True,
    max_results: int = 4096,
    pointer_size: int = 8,
    seeds: Optional[Mapping[int, Label]] = None,
) -> Tuple[ConstantUse, ...]:
    """Collect IOCTL-looking constants used in comparisons, switch cases and
    switch-base subtractions (``x - 0x222000``).  ``roots`` may be an
    :class:`ILFunction`, an :class:`ILExpr` or an iterable of expressions.

    Subtraction chains are folded, so a comparison of ``code - 0x2D4400 - 0x60C04``
    against ``4`` yields ``0x335008`` rather than the meaningless deltas.  Values
    compared against data derived from ``IoControlCode`` (see :mod:`.flow`; pass
    ``seeds`` for the function's parameters) are marked ``derived`` and bypass the
    strict filter.  Relational comparisons get the ``"range"`` context.
    """
    if isinstance(roots, ILExpr):
        target: Any = roots
    elif isinstance(roots, ILFunction):
        target = roots
    else:
        target = [node for node in roots if isinstance(node, ILExpr)] if not isinstance(roots, (str, bytes)) else []
    analysis = analyze_function(target, pointer_size, seeds, strict=strict, max_results=max_results)
    return tuple(sorted(analysis.candidates, key=lambda c: (c.value, c.address, c.context)))


# ------------------------------------------------------------------ handler facts


def analyze_handler(fn: ILFunction, pointer_size: int = 8, irp_param_index: int = 1) -> HandlerFacts:
    """Facts about a WDM dispatch routine ``NTSTATUS f(PDEVICE_OBJECT, PIRP)``.

    Tracks the ``PIRP`` parameter and ``IoGetCurrentIrpStackLocation`` results
    (``Irp->Tail.Overlay.CurrentStackLocation``) to see which request buffers are
    read, and records the names of referenced imports/functions (taken from the
    ``name`` operand the adapter attaches to constant pointers).
    """
    if not isinstance(fn, ILFunction):
        raise TypeError("expected ILFunction")
    seeds: Dict[int, Label] = {}
    if isinstance(irp_param_index, int) and not isinstance(irp_param_index, bool) and irp_param_index >= 0:
        seeds[irp_param_index] = Label(K_IRP)
    return analyze_function(fn, pointer_size, seeds).facts


def direct_callees(fn: ILFunction, pointer_size: int = 8) -> Tuple[int, ...]:
    """Targets of direct calls/tail calls in ``fn`` (sorted, unique)."""
    targets: Set[int] = set()
    for stmt in _statements(fn):
        for node, _ in walk(stmt):
            if node.op in CALL_OPS:
                dest = strip_wrappers(node.get("dest"))
                if isinstance(dest, ILExpr) and dest.op in ("CONST_PTR", "CONST"):
                    value = const_value(dest)
                    if value is not None and value > 0:
                        targets.add(_mask_pointer(value, pointer_size))
    return tuple(sorted(targets))
