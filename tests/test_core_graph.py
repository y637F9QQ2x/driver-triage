"""Interprocedural handler analysis and candidate selection (core/graph.py)."""

from __future__ import annotations

import time

from _perf import check_budget
from driver_triage.core.flow import K_CODE, K_TYPE3, ConstantUse, Label, PartialUse, framework_seeds
from driver_triage.core.graph import MAX_REBUILT, analyze_handler_graph, select_candidates
from driver_triage.core.il import ILExpr, ILFunction, ILVar


def E(op, address=0, size=0, **fields):
    return ILExpr(op, tuple(fields.items()), address, size)


def V(var, size=8):
    return E("VAR", size=size, var=var)


def C(value, size=8):
    return E("CONST", size=size, constant=value)


def P(value, name=None):
    fields = {"constant": value}
    if name:
        fields["name"] = name
    return E("CONST_PTR", **fields)


def reg(name, storage):
    return ILVar(f"register:0:{storage}", name, "register", storage)


def LOAD(base, offset, size=8):
    return E("LOAD", size=size, src=E("ADD", left=base, right=C(offset)))


A1, A2, A3, RAX, RCX, RDX = (reg(n, i) for i, n in enumerate(["a1", "a2", "a3", "rax", "rcx", "rdx"], 1))
PROBE = E("IMPORT", constant=0x9000, name="ProbeForRead")


def make_loader(functions):
    calls = []

    def load(start):
        calls.append(start)
        if start not in functions:
            return None
        mlil, hlil = functions[start]
        return mlil, hlil

    return load, calls


def dispatch_calling_worker(worker_body, extra=()):
    """Dispatch(Dev, Irp) -> Worker(Irp, IoStack, Type3InputBuffer)"""
    dispatch = ILFunction(0x1000, "Dispatch", (A1, A2), (
        E("SET_VAR", 0x1004, dest=RAX, src=LOAD(V(A2), 0xB8)),
        E("SET_VAR", 0x1008, dest=RCX, src=LOAD(V(RAX), 0x18, 4)),
        E("IF", 0x100C, condition=E("CMP_E", size=4, left=V(RCX, 4), right=C(0x222003, 4))),
        E("CALL", 0x1010, output=(), dest=P(0x2000), params=(V(A2), V(RAX), V(RCX))),
    ) + tuple(extra))
    worker = ILFunction(0x2000, "Worker", (A1, A2, A3), tuple(worker_body))
    return dispatch, worker


def test_callee_reads_are_attributed_through_parameters():
    dispatch, worker = dispatch_calling_worker([
        E("SET_VAR", 0x2004, dest=RDX, src=LOAD(V(A2), 0x20)),                        # IoStack->Type3InputBuffer
        E("SET_VAR", 0x2008, dest=RAX, src=LOAD(V(A1), 0x70)),                        # Irp->UserBuffer
        E("IF", 0x200C, condition=E("CMP_E", size=4, left=V(A3, 4), right=C(0x222007, 4))),
    ])
    load, _ = make_loader({0x1000: (dispatch, None), 0x2000: (worker, None)})
    result = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"))
    facts = result.facts
    assert facts.reads_type3_input_buffer and facts.reads_user_buffer and facts.path_tracked
    assert facts.unprobed_sources == frozenset({"type3", "user_buffer"})
    assert {(s, k) for k, s, _ in result.unprobed} == {(0x2000, "type3"), (0x2000, "user_buffer")}
    derived = {(start, use.value) for start, use in result.candidates if use.derived}
    assert derived == {(0x1000, 0x222003), (0x2000, 0x222007)}
    assert result.functions == (0x1000, 0x2000) and facts.functions_analyzed == 2


def test_probe_in_the_receiving_callee_covers_the_caller():
    dispatch = ILFunction(0x1000, "Dispatch", (A1, A2), (
        E("SET_VAR", 0x1004, dest=RAX, src=LOAD(LOAD(V(A2), 0xB8), 0x20)),          # Type3InputBuffer
        E("CALL", 0x1008, output=(), dest=P(0x2000), params=(V(RAX),)),
    ))
    worker = ILFunction(0x2000, "Validate", (A1,), (E("CALL", 0x2004, output=(), dest=PROBE, params=(V(A1),)),))
    load, _ = make_loader({0x1000: (dispatch, None), 0x2000: (worker, None)})
    result = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"))
    assert result.facts.unprobed_sources == frozenset()
    assert K_TYPE3 in result.facts.probed_kinds


def test_probe_in_an_unrelated_helper_does_not_hide_the_read():
    dispatch, worker = dispatch_calling_worker(
        [E("SET_VAR", 0x2004, dest=RDX, src=LOAD(V(A2), 0x20))],
        extra=[E("CALL", 0x1014, output=(), dest=P(0x3000), params=())],
    )
    helper = ILFunction(0x3000, "Unrelated", (), (E("CALL", 0x3004, output=(), dest=PROBE, params=(V(RCX),)),))
    load, _ = make_loader({0x1000: (dispatch, None), 0x2000: (worker, None), 0x3000: (helper, None)})
    result = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"))
    assert result.facts.unprobed_sources == frozenset({"type3"})
    assert "ProbeForRead" in result.facts.referenced_names


def test_probe_in_the_caller_covers_the_callee():
    dispatch, worker = dispatch_calling_worker(
        [E("SET_VAR", 0x2004, dest=RDX, src=LOAD(V(A2), 0x20))],
        extra=[E("CALL", 0x1014, output=(), dest=PROBE, params=(V(RDX),))],
    )
    load, _ = make_loader({0x1000: (dispatch, None), 0x2000: (worker, None)})
    assert analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm")).facts.unprobed_sources == frozenset()


def test_depth_budget_missing_functions_recursion_and_check():
    dispatch, worker = dispatch_calling_worker([E("CALL", 0x2004, output=(), dest=P(0x1000), params=(V(A1),)),
                                                E("CALL", 0x2008, output=(), dest=P(0x4000), params=())])
    load, calls = make_loader({0x1000: (dispatch, None), 0x2000: (worker, None)})
    checks = []
    result = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"), check=lambda: checks.append(1))
    assert result.unavailable == (0x4000,) and 0x1000 not in calls[1:]  # recursion back to the root is skipped
    assert len(checks) == 3
    shallow = analyze_handler_graph(0x1000, make_loader({0x1000: (dispatch, None)})[0], max_depth=0)
    assert shallow.functions == (0x1000,)
    budget = analyze_handler_graph(0x1000, make_loader({0x1000: (dispatch, None), 0x2000: (worker, None)})[0],
                                   max_functions=1)
    assert budget.budget_hit and budget.functions == (0x1000,)
    missing = analyze_handler_graph(0x5000, make_loader({})[0])
    assert missing.facts is None and missing.unavailable == (0x5000,)
    empty_pair = analyze_handler_graph(0x5000, lambda start: (None, None))
    assert empty_pair.facts is None


def test_visit_limit_and_hlil_flows_and_truncation_and_wdf_names():
    hlil = ILFunction(0x1000, "Dispatch", (A1, A2), (E("BLOCK", 0x1000, body=(
        E("CALL", 0x1010, dest=P(0x2000), params=(V(A2),)),
        E("SWITCH", 0x1020, condition=V(RCX), cases=(E("CASE", 0x1030, values=(C(0x222003),), body=E("NOP")),)),
    )),), level="hlil", truncated=True)
    worker = ILFunction(0x2000, "W", (A1,), (E("SET_VAR", 0x2004, dest=RAX, src=LOAD(V(A1), 0x70)),))
    load, _ = make_loader({0x1000: (None, hlil), 0x2000: (worker, None)})
    seen = []
    result = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"),
                                   wdf_calls=lambda fn: seen.append(fn.start) or {})
    assert result.truncated == (0x1000,)
    assert result.facts.reads_user_buffer  # the HLIL call passes the IRP to W
    assert seen == [0x2000]
    limited = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"), max_functions=1)
    assert limited.budget_hit


def test_select_candidates_dataflow_mode_and_range_corroboration():
    uses = [
        (1, ConstantUse(0x222003, 0x10, "cmp", True)),
        (1, ConstantUse(0x222010, 0x14, "range", True)),          # not corroborated -> dropped
        (1, ConstantUse(0x222003, 0x18, "range", True)),          # corroborated -> kept
        (1, ConstantUse(0x9C40E400, 0x1C, "cmp", False)),         # unrelated constant -> dropped
    ]
    selected = select_candidates(uses)
    assert selected.mode == "dataflow"
    assert [(u.value, u.context) for _, u in selected.uses] == [(0x222003, "cmp"), (0x222003, "range")]
    heuristic = select_candidates([(1, ConstantUse(0x9C40E400, 0x1C, "cmp", False))])
    assert heuristic.mode == "heuristic" and len(heuristic.uses) == 1


def test_select_candidates_rebuilds_function_dispatch():
    uses = [(1, ConstantUse(0x800, 0x20, "function", True)), (1, ConstantUse(0x801, 0x24, "function", True))]
    partials = [(1, PartialUse("device", 0x22, 0x10))]
    selected = select_candidates(uses, partials)
    assert [u.value for _, u in selected.uses] == [0x222000, 0x222004]
    assert selected.device_types == (0x22,) and selected.method_unchecked
    with_method = select_candidates(uses, partials + [(1, PartialUse("method", 3, 0x30)),
                                                      (1, PartialUse("access", 2, 0x34))])
    assert [u.value for _, u in with_method.uses] == [0x22A003, 0x22A007] and not with_method.method_unchecked
    no_device = select_candidates(uses)
    assert [u.value for _, u in no_device.uses] == [0x2000, 0x2004]
    assert Label(K_CODE).decode(1) == ("full", 1)


def test_select_candidates_caps_the_function_number_by_device_type_product():
    small = select_candidates([(1, ConstantUse(0x800, 0x20, "function", True))], [(1, PartialUse("device", 0x22, 0x10))])
    assert [u.value for _, u in small.uses] == [0x222000] and small.truncated is False
    assert select_candidates([(1, ConstantUse(0x222003, 0x10, "cmp", True))]).truncated is False
    functions = [(1, ConstantUse(n, 0x10000 + 4 * n, "function", True)) for n in range(4096)]
    devices = [(1, PartialUse("device", d, 0x40000 + d)) for d in range(1, 4097)]
    exact = [(2, ConstantUse(0x222003, 0x50000, "cmp", True))]
    started = time.perf_counter()
    selected = select_candidates(functions + exact, devices)
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)
    rebuilt = [u for _, u in selected.uses if u.context == "function"]
    assert len(rebuilt) == MAX_REBUILT == 16384 and selected.truncated
    assert [u.value for _, u in selected.uses if u.context == "cmp"] == [0x222003]  # other uses are kept
    assert selected.method_unchecked and len(selected.device_types) == 4096
    at_limit = select_candidates(functions[:4], devices)  # 4 x 4096 = exactly the cap: nothing left out
    assert len(at_limit.uses) == MAX_REBUILT and not at_limit.truncated


def _long_dispatch(statements):
    """Dispatch(Dev, Irp) loading IoControlCode, ``statements`` filler assignments (2 IL nodes
    each) and a compare at the very end."""
    body = [E("SET_VAR", 0x1004, dest=RAX, src=LOAD(V(A2), 0xB8)),
            E("SET_VAR", 0x1008, dest=RCX, src=LOAD(V(RAX), 0x18, 4))]
    body += [E("SET_VAR", 0x2000 + i, dest=RDX, src=C(i)) for i in range(statements)]
    body.append(E("IF", 0x9000, condition=E("CMP_E", size=4, left=V(RCX, 4), right=C(0x222003, 4))))
    return ILFunction(0x1000, "Dispatch", (A1, A2), tuple(body))


def test_max_nodes_bounds_the_traversal_of_each_function():
    load, _ = make_loader({0x1000: (_long_dispatch(2500), None)})  # about 5000 nodes
    cut = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"), max_nodes=2000)
    assert cut.truncated == (0x1000,) and not [u for _, u in cut.candidates if u.value == 0x222003]
    whole = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"), max_nodes=20_000)
    assert whole.truncated == ()
    assert [(start, u.value, u.address, u.derived) for start, u in whole.candidates] == [
        (0x1000, 0x222003, 0x9000, True)]
    default = analyze_handler_graph(0x1000, load, seeds=framework_seeds("wdm"))
    assert default == whole  # the default (flow's 400k node cap) covers it as well


def test_wide_graph_function_budget_is_linear():
    callees = 20_000
    root = ILFunction(0x100000, "Dispatch", (A1, A2), tuple(
        E("CALL", 0x100000 + i, output=(), dest=P(0x200000 + 0x10 * i), params=()) for i in range(callees - 1)))
    functions = {0x100000: (root, None)}
    for i in range(callees - 1):
        functions[0x200000 + 0x10 * i] = (ILFunction(0x200000 + 0x10 * i, "", (), ()), None)
    load, calls = make_loader(functions)
    started = time.perf_counter()
    result = analyze_handler_graph(0x100000, load, max_depth=1, max_functions=callees)
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)
    assert len(result.functions) == callees and not result.budget_hit
    assert len(calls) == callees
    over = analyze_handler_graph(0x100000, make_loader(functions)[0], max_depth=1, max_functions=callees - 1)
    assert over.budget_hit and len(over.functions) == callees - 1
