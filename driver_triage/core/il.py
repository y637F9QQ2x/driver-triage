"""A tiny, Binary-Ninja-independent representation of IL expression trees.

The adapter converts Binary Ninja MLIL/HLIL instructions into these immutable
objects (operation names without the ``MLIL_``/``HLIL_`` prefix and operands
keyed by their Binary Ninja operand names), so every analysis in
:mod:`driver_triage.core.analysis` is plain, testable Python.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Iterator, List, Optional, Tuple, Union

__all__ = [
    "ILVar", "ILExpr", "ILFunction", "CONST_OPS", "CALL_OPS", "WRAPPER_OPS", "CMP_EQ_OPS", "CMP_OPS",
    "LOAD_OPS", "STORE_OPS", "ASSIGN_OPS", "walk", "const_value", "strip_wrappers", "var_of",
    "decompose_address", "to_signed64", "memory_target", "mask_pointer",
    "MAX_WALK_NODES", "MAX_WALK_DEPTH",
]

CONST_OPS = frozenset({"CONST", "CONST_PTR", "IMPORT", "EXTERN_PTR"})
CALL_OPS = frozenset({"CALL", "TAILCALL", "CALL_UNTYPED", "TAILCALL_UNTYPED"})
WRAPPER_OPS = frozenset({"ZX", "SX", "LOW_PART"})
CMP_EQ_OPS = frozenset({"CMP_E", "CMP_NE"})
CMP_OPS = frozenset({"CMP_E", "CMP_NE", "CMP_SLT", "CMP_ULT", "CMP_SLE", "CMP_ULE", "CMP_SGE", "CMP_UGE",
                     "CMP_SGT", "CMP_UGT"})
#: Memory reads: MLIL ``LOAD``/``LOAD_STRUCT`` and HLIL ``DEREF``/``DEREF_FIELD``.
LOAD_OPS = frozenset({"LOAD", "LOAD_STRUCT", "DEREF", "DEREF_FIELD"})
STORE_OPS = frozenset({"STORE", "STORE_STRUCT"})
#: Variable definitions (MLIL ``SET_VAR*``, HLIL ``VAR_INIT``/``ASSIGN``).
ASSIGN_OPS = frozenset({"SET_VAR", "SET_VAR_FIELD", "SET_VAR_SPLIT", "SET_VAR_ALIASED", "SET_VAR_ALIASED_FIELD",
                        "VAR_INIT", "ASSIGN"})

MAX_WALK_NODES = 500_000
MAX_WALK_DEPTH = 512


@dataclass(frozen=True)
class ILVar:
    """A variable; ``ident`` must be unique within its function."""

    ident: str
    name: str = ""
    kind: str = "other"  # "stack" | "register" | "flag" | "other"
    storage: int = 0


@dataclass(frozen=True)
class ILExpr:
    """An IL node: ``op`` plus ordered ``(operand_name, value)`` pairs."""

    op: str
    fields: Tuple[Tuple[str, Any], ...] = ()
    address: int = 0
    size: int = 0

    def get(self, name: str, default: Any = None) -> Any:
        for key, value in self.fields:
            if key == name:
                return value
        return default


@dataclass(frozen=True)
class ILFunction:
    """One function: parameters and top-level statements in program order."""

    start: int
    name: str = ""
    params: Tuple[ILVar, ...] = ()
    body: Tuple[ILExpr, ...] = ()
    level: str = "mlil"
    truncated: bool = False


def to_signed64(value: int) -> int:
    """Interpret a 64-bit unsigned constant as signed (``0xFFFF...F8 -> -8``)."""
    value &= (1 << 64) - 1
    return value - (1 << 64) if value >= 1 << 63 else value


def const_value(expr: Any) -> Optional[int]:
    """Integer value of a constant node, or ``None``."""
    if not isinstance(expr, ILExpr) or expr.op not in CONST_OPS:
        return None
    value = expr.get("constant")
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if expr.op == "EXTERN_PTR":
        extra = expr.get("offset", 0)
        if isinstance(extra, int) and not isinstance(extra, bool):
            value += extra
    return value


def strip_wrappers(expr: Any, limit: int = 8) -> Any:
    """Remove zero/sign-extension and low-part wrappers."""
    for _ in range(limit):
        if isinstance(expr, ILExpr) and expr.op in WRAPPER_OPS:
            expr = expr.get("src")
        else:
            break
    return expr


def var_of(expr: Any) -> Optional[ILVar]:
    """The variable read by a ``VAR`` node (MLIL ``src`` or HLIL ``var``)."""
    expr = strip_wrappers(expr)
    if isinstance(expr, ILExpr) and expr.op in ("VAR", "VAR_SSA"):
        candidate = expr.get("src")
        if not isinstance(candidate, ILVar):
            candidate = expr.get("var")
        if isinstance(candidate, ILVar):
            return candidate
    return None


def decompose_address(expr: Any, max_depth: int = 16) -> Optional[Tuple[Any, int]]:
    """Split ``base + c1 + c2 - c3`` into ``(base, c1 + c2 - c3)``."""
    if not isinstance(expr, ILExpr):
        return None
    offset = 0
    node: Any = expr
    for _ in range(max_depth):
        if not isinstance(node, ILExpr):
            break
        if node.op == "ADD":
            left, right = node.get("left"), node.get("right")
            right_const = const_value(right)
            left_const = const_value(left)
            if right_const is not None and (left_const is None or right.op == "CONST"):
                offset += to_signed64(right_const)
                node = left
                continue
            if left_const is not None:
                offset += to_signed64(left_const)
                node = right
                continue
            break
        if node.op == "SUB":
            right_const = const_value(node.get("right"))
            if right_const is None:
                break
            offset -= to_signed64(right_const)
            node = node.get("left")
            continue
        break
    return node, offset


def mask_pointer(value: int, pointer_size: int) -> int:
    """``value`` truncated to the pointer width."""
    return value & ((1 << (8 * pointer_size)) - 1)


def _int_field(node: ILExpr, name: str) -> Optional[int]:
    value = node.get(name, 0)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def memory_target(node: Any, max_depth: int = 8) -> Optional[Tuple[Any, int]]:
    """``(base, offset)`` addressed by a memory access node, at MLIL or HLIL level.

    Handles ``LOAD``/``STORE`` (address operand), ``LOAD_STRUCT``/``STORE_STRUCT``
    (address plus member offset), HLIL ``DEREF`` and ``DEREF_FIELD``, and HLIL
    ``STRUCT_FIELD`` applied to another memory access (``a->b.c``).
    """
    if not isinstance(node, ILExpr) or max_depth <= 0:
        return None
    op = node.op
    if op in ("LOAD", "STORE", "DEREF"):
        return decompose_address(node.get("dest") if op == "STORE" else node.get("src"))
    if op in ("LOAD_STRUCT", "STORE_STRUCT", "DEREF_FIELD"):
        extra = _int_field(node, "offset")
        split = decompose_address(node.get("dest") if op == "STORE_STRUCT" else node.get("src"))
        if extra is None or split is None:
            return None
        return split[0], split[1] + extra
    if op == "STRUCT_FIELD":
        extra = _int_field(node, "offset")
        inner = node.get("src")
        if extra is None or not isinstance(inner, ILExpr) or inner.op not in LOAD_OPS | {"STRUCT_FIELD"}:
            return None
        split = memory_target(inner, max_depth - 1)
        if split is None:
            return None
        return split[0], split[1] + extra
    return None


def _children(value: Any, out: List[Any]) -> None:
    if isinstance(value, ILExpr):
        out.append(value)
    elif isinstance(value, tuple):
        for item in value:
            if isinstance(item, ILExpr):
                out.append(item)
            elif isinstance(item, tuple):
                out.extend(sub for sub in item if isinstance(sub, ILExpr))


def walk(
    roots: Union[ILExpr, Iterable[ILExpr]],
    *,
    max_nodes: int = MAX_WALK_NODES,
    max_depth: int = MAX_WALK_DEPTH,
) -> Iterator[Tuple[ILExpr, int]]:
    """Iterative pre-order traversal yielding ``(node, nearest_address)``.

    ``nearest_address`` is the node's own address, or the closest ancestor's when
    the node has none.  Traversal is bounded by ``max_nodes`` and ``max_depth``
    and never recurses, so hostile trees cannot exhaust the Python stack.
    """
    if isinstance(roots, ILExpr):
        initial = [roots]
    else:
        initial = [node for node in roots if isinstance(node, ILExpr)]
    stack: List[Tuple[ILExpr, int, int]] = [(node, node.address, 0) for node in reversed(initial)]
    emitted = 0
    while stack and emitted < max_nodes:
        node, inherited, depth = stack.pop()
        address = node.address or inherited
        emitted += 1
        yield node, address
        if depth >= max_depth:
            continue
        children: List[Any] = []
        for _, value in node.fields:
            _children(value, children)
        for child in reversed(children):
            stack.append((child, address, depth + 1))
