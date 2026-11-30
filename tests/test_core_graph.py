"""Interprocedural handler analysis and candidate selection (core/graph.py)."""

from __future__ import annotations

from driver_triage.core.flow import K_CODE, K_TYPE3, ConstantUse, Label, PartialUse, framework_seeds
from driver_triage.core.graph import analyze_handler_graph, select_candidates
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
