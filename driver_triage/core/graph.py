"""Interprocedural analysis of one control-code handler.

Starting at a dispatch routine / KMDF callback / ``FastIoDeviceControl`` with
labelled parameters (see :func:`.flow.framework_seeds`), every direct callee is
analysed up to ``max_depth`` levels.  Callees receive the labels of the values
they are passed (``HandleIoctl(Irp, IoStack)``, ``Worker(Type3InputBuffer)``),
so request fields read in helpers are still attributed correctly.

User-pointer probing is evaluated *per call path*: a raw user pointer read in a
function is covered when that function, one of its callers on the current path
or a callee that receives the pointer probes it.  A probe in an unrelated helper
does not hide an unprobed read elsewhere.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from .flow import (
    MAX_TRAVERSAL_NODES,
    USER_POINTER_KINDS,
    ConstantUse,
    FunctionAnalysis,
    HandlerFacts,
    Label,
    PartialUse,
    TableRef,
    analyze_function,
)
from .il import ILFunction

__all__ = [
    "GraphResult", "Loader", "analyze_handler_graph", "select_candidates", "SelectedCandidates",
    "MAX_VISITS_FACTOR", "MAX_REBUILT",
]

#: ``start -> (MLIL, HLIL)`` or ``None`` when no function exists there.
Loader = Callable[[int], Optional[Tuple[Optional[ILFunction], Optional[ILFunction]]]]
MAX_VISITS_FACTOR = 8
#: Most full codes :func:`select_candidates` rebuilds from function-number-only dispatch
#: (function numbers x device types); real drivers check one to three device types.
MAX_REBUILT = 4 * 4096

SeedKey = Tuple[Tuple[int, Label], ...]


@dataclass(frozen=True)
class GraphResult:
    facts: Optional[HandlerFacts]
    candidates: Tuple[Tuple[int, ConstantUse], ...] = ()
    partials: Tuple[Tuple[int, PartialUse], ...] = ()
    tables: Tuple[Tuple[int, TableRef], ...] = ()
    functions: Tuple[int, ...] = ()
    truncated: Tuple[int, ...] = ()
    unavailable: Tuple[int, ...] = ()
    budget_hit: bool = False
    #: ``(kind, function start, address)`` of user-pointer reads with no probe on their call path
    unprobed: Tuple[Tuple[str, int, int], ...] = ()
    #: starts of functions whose analysis hit a result or branch cap (see ``FunctionAnalysis.capped``)
    capped: Tuple[int, ...] = ()


def _key(seeds: Mapping[int, Label]) -> SeedKey:
    return tuple(sorted(seeds.items(), key=lambda item: item[0]))


def analyze_handler_graph(
    root: int,
    load: Loader,
    *,
    pointer_size: int = 8,
    seeds: Optional[Mapping[int, Label]] = None,
    strict: bool = True,
    max_depth: int = 2,
    max_functions: int = 400,
    wdf_calls: Optional[Callable[[ILFunction], Mapping[int, str]]] = None,
    check: Optional[Callable[[], None]] = None,
    max_nodes: int = MAX_TRAVERSAL_NODES,
) -> GraphResult:
    """Analyse the handler at ``root`` and its callees (see the module docstring).

    ``load`` returns the IL of a function, ``wdf_calls`` the resolved KMDF calls
    of one function (``address -> name``) and ``check`` is invoked before each new
    function is analysed (it may raise to cancel).  ``max_nodes`` bounds the IL
    nodes traversed per function (see :func:`.flow.analyze_function`).
    """
    analyses: Dict[Tuple[int, SeedKey], Tuple[Optional[FunctionAnalysis], Optional[FunctionAnalysis]]] = {}
    missing: Set[int] = set()
    order: List[int] = []
    ordered: Set[int] = set()  # the members of ``order``, for O(1) budget checks
    truncated: Set[int] = set()
    capped: Set[int] = set()
    unprobed: Set[Tuple[str, int, int]] = set()
    state = {"budget": False, "visits": 0}
    visit_limit = max(1, max_functions) * MAX_VISITS_FACTOR

    def get(start: int, child_seeds: Mapping[int, Label]
            ) -> Optional[Tuple[Optional[FunctionAnalysis], Optional[FunctionAnalysis]]]:
        key = (start, _key(child_seeds))
        if key in analyses:
            return analyses[key]
        if start in missing:
            return None
        if start not in ordered and len(order) >= max_functions:
            state["budget"] = True
            return None
        if check is not None:
            check()
        pair = load(start)
        if pair is None or (pair[0] is None and pair[1] is None):
            missing.add(start)
            return None
        mlil, hlil = pair
        calls: Mapping[int, str] = {}
        if wdf_calls is not None and mlil is not None:
            calls = wdf_calls(mlil)
        result = tuple(
            analyze_function(fn, pointer_size, child_seeds, strict=strict, wdf_calls=calls, max_nodes=max_nodes,
                             check=check)
            if fn is not None else None
            for fn in (mlil, hlil)
        )
        if start not in ordered:
            ordered.add(start)
            order.append(start)
        if any(fn is not None and fn.truncated for fn in (mlil, hlil)) or any(
                a is not None and a.truncated for a in result):
            truncated.add(start)
        if any(a is not None and a.capped for a in result):
            capped.add(start)
        analyses[key] = result  # type: ignore[assignment]
        return analyses[key]

    def visit(start: int, child_seeds: Mapping[int, Label], depth: int, ancestor_probe: bool,
              path: FrozenSet[int]) -> bool:
        state["visits"] += 1
        if state["visits"] > visit_limit:
            state["budget"] = True
            return False
        pair = get(start, child_seeds)
        if pair is None:
            return False
        parts = [a for a in pair if a is not None]
        local_probe = any(a.local_probe for a in parts)
        covered = ancestor_probe or local_probe
        subtree_probe = local_probe
        user_probe_below = False
        if depth < max_depth:
            flows: Dict[int, Dict[int, Label]] = {}
            for analysis in reversed(parts):  # MLIL (first) wins over HLIL for the same argument
                for flow in analysis.flows:
                    flows.setdefault(flow.target, {})[flow.index] = flow.label
            callees = sorted({c for a in parts for c in a.callees})
            for target in callees:
                if target in path or target == start:
                    continue
                passed = flows.get(target, {})
                below = visit(target, passed, depth + 1, covered, path | {target})
                subtree_probe = subtree_probe or below
                if below and any(label.kind in USER_POINTER_KINDS for label in passed.values()):
                    user_probe_below = True
        if not covered and not user_probe_below:
            for analysis in parts:
                for kind, address in analysis.sources:
                    unprobed.add((kind, start, address))
        return subtree_probe

    root_seeds = dict(seeds or {})
    visit(root, root_seeds, 0, False, frozenset({root}))
    facts: Optional[HandlerFacts] = None
    candidates: Dict[Tuple[int, int, int, str], Tuple[int, ConstantUse]] = {}
    partials: Dict[Tuple[int, str, int, int], Tuple[int, PartialUse]] = {}
    tables: Dict[Tuple[int, int, int], Tuple[int, TableRef]] = {}
    for (start, _), pair in analyses.items():
        for analysis in pair:
            if analysis is None:
                continue
            current = replace(analysis.facts, functions_analyzed=0)
            facts = current if facts is None else facts.merge(current)
            for use in analysis.candidates:
                key = (use.value, use.address, start, use.context)
                existing = candidates.get(key)
                if existing is None or _better(use, existing[1]):
                    candidates[key] = (start, use)
            for part in analysis.partials:
                partials.setdefault((start, part.kind, part.value, part.address), (start, part))
            for table in analysis.tables:
                tables.setdefault((start, table.address, table.base), (start, table))
    if facts is not None:
        facts = replace(facts, functions_analyzed=len(order), path_tracked=True,
                        unprobed_sources=frozenset(kind for kind, _, _ in unprobed))
    return GraphResult(
        facts=facts,
        candidates=tuple(candidates[k] for k in sorted(candidates)),
        partials=tuple(partials[k] for k in sorted(partials)),
        tables=tuple(tables[k] for k in sorted(tables)),
        functions=tuple(order),
        truncated=tuple(sorted(truncated)),
        unavailable=tuple(sorted(missing)),
        budget_hit=bool(state["budget"]),
        unprobed=tuple(sorted(unprobed)),
        capped=tuple(sorted(capped)),
    )


def _better(new: ConstantUse, old: ConstantUse) -> bool:
    """Prefer derived uses and uses that carry branch information."""
    if new.derived != old.derived:
        return new.derived
    return (new.handler is not None or new.branch is not None) and old.handler is None and old.branch is None


@dataclass(frozen=True)
class SelectedCandidates:
    uses: Tuple[Tuple[int, ConstantUse], ...]
    #: ``"dataflow"`` (codes proven to be compared with IoControlCode) or ``"heuristic"``
    mode: str
    #: device types the driver checks separately (``(code >> 16) == X``)
    device_types: Tuple[int, ...] = ()
    #: ``True`` when the driver dispatches on the function number but never checks the method bits
    method_unchecked: bool = False
    #: ``True`` when more than :data:`MAX_REBUILT` codes would have been rebuilt from function numbers
    truncated: bool = False


def select_candidates(candidates: Sequence[Tuple[int, ConstantUse]],
                      partials: Sequence[Tuple[int, PartialUse]] = ()) -> SelectedCandidates:
    """Keep the uses worth reporting.

    * When any use is derived from ``IoControlCode`` only derived uses are kept
      (unrelated constants that merely look like codes are dropped); otherwise the
      heuristic results are the fallback.
    * Relational (``range``) comparisons are kept only for codes that also appear
      in an equality comparison, a switch case or a table.
    * Function-number-only dispatch (``((code >> 2) & 0xFFF) == n``) is rebuilt
      into full codes with the device type (and method/access bits) the driver
      checks; when the device type is never checked the code keeps device type 0.
      At most :data:`MAX_REBUILT` codes are rebuilt (``truncated`` is then set).
    """
    derived = [item for item in candidates if item[1].derived]
    mode = "dataflow" if derived else "heuristic"
    pool = derived if derived else list(candidates)
    devices = sorted({p.value for _, p in partials if p.kind == "device"})
    methods = sorted({p.value for _, p in partials if p.kind == "method"})
    accesses = sorted({p.value for _, p in partials if p.kind == "access"})
    method = methods[0] if len(methods) == 1 else 0
    access = accesses[0] if len(accesses) == 1 else 0
    rebuilt: List[Tuple[int, ConstantUse]] = []
    function_uses = False
    rebuilt_count = 0
    truncated = False
    for start, use in pool:
        if use.context != "function":
            rebuilt.append((start, use))
            continue
        function_uses = True
        if truncated:
            continue  # the cross product is capped; the remaining function numbers are not rebuilt
        for device in devices or [0]:
            if rebuilt_count >= MAX_REBUILT:
                truncated = True
                break
            code = (device << 16) | (access << 14) | ((use.value & 0xFFF) << 2) | method
            rebuilt.append((start, replace(use, value=code)))
            rebuilt_count += 1
    exact = {use.value for _, use in rebuilt if use.context in ("cmp", "case", "table", "function")}
    kept = [(start, use) for start, use in rebuilt if use.context != "range" or use.value in exact]
    unique: Dict[Tuple[int, int, str, int], Tuple[int, ConstantUse]] = {}
    for start, use in kept:
        unique.setdefault((use.value, use.address, use.context, start), (start, use))
    return SelectedCandidates(
        uses=tuple(unique[k] for k in sorted(unique)),
        mode=mode,
        device_types=tuple(devices),
        method_unchecked=function_uses and not methods,
        truncated=truncated,
    )
