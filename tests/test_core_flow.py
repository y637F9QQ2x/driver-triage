"""Request data flow (core/flow.py): labels, handler facts, IOCTL candidates and branches."""

from __future__ import annotations

import pytest

from driver_triage.core.flow import (
    K_CODE,
    K_FASTIO_IN,
    K_IN_LEN,
    K_IRP,
    K_TYPE3,
    K_UNSAFE_IN,
    K_USER_BUFFER,
    BranchFacts,
    ConstantUse,
    HandlerFacts,
    Label,
    analyze_function,
    framework_seeds,
)
from driver_triage.core.il import ILExpr, ILFunction, ILVar


def E(op, address=0, size=0, **fields):
    return ILExpr(op, tuple(fields.items()), address, size)


def V(var, size=8):
    return E("VAR", size=size, var=var)


def C(value, size=8):
    return E("CONST", size=size, constant=value)


def P(value, name=None):
    fields = {"constant": value}
    if name is not None:
        fields["name"] = name
    return E("CONST_PTR", size=8, **fields)


def I(value, name):
    return E("IMPORT", constant=value, name=name)


def reg(name, storage):
    return ILVar(f"register:0:{storage}", name, "register", storage)


def stack(name, offset):
    return ILVar(f"stack:0:{offset}", name, "stack", offset)


def LOAD(base, offset=0, size=8):
    address = base if not offset else E("ADD", left=base, right=C(offset))
    return E("LOAD", size=size, src=address)


DEV, IRP, RAX, RBX, RCX, RDX, R8, R9 = (reg(n, i) for i, n in enumerate(
    ["DeviceObject", "Irp", "rax", "rbx", "rcx", "rdx", "r8", "r9"], 1))
IOSL = reg("iosl", 40)
SEEDS = framework_seeds("wdm")


def fn(*body, params=(DEV, IRP), start=0x1000):
    return ILFunction(start, "f", tuple(params), tuple(body))


def iosl_prologue(address=0x10):
    return E("SET_VAR", address, dest=IOSL, src=LOAD(V(IRP), 0xB8))


# ------------------------------------------------------------------------ labels


def test_label_arithmetic_and_decode():
    code = Label(K_CODE)
    assert code.decode(0x222003) == ("full", 0x222003)
    sub = code.sub(0x222000)
    assert sub.decode(3) == ("full", 0x222003)
    assert sub.sub(-0x10).delta == 0x221FF0
    assert sub.masked(0xFF) is None  # masks only on the raw code
    jump_table = sub.shifted(2)
    assert jump_table.decode(1) == ("full", 0x222004)
    assert sub.sub(4).shifted(3) is None
    function = code.shifted(2).masked(0xFFF)
    assert function.decode(0x800) == ("function", 0x800)
    premask = code.masked(0x3FFC).shifted(2)
    assert premask.decode(0x801) == ("function", 0x801)
    assert code.shifted(16).decode(0x22) == ("device", 0x22)
    assert code.masked(0xFFFF0000).decode(0x220000) == ("device", 0x22)
    assert code.masked(3).decode(3) == ("method", 3)
    assert code.shifted(14).masked(3).decode(2) == ("access", 2)
    assert code.masked(0xC000).decode(0x4000) == ("access", 1)
    assert code.masked(0xC000).shifted(14).decode(1) == ("access", 1)
    assert code.masked(0x7).decode(1) is None
    assert code.shifted(0) is None and code.shifted(40) is None
    assert code.shifted(2).shifted(2) is None
    assert code.masked(0) is None and code.masked(3).masked(1) is None
    other = Label(K_TYPE3)
    assert other.sub(1) is None and other.shifted(2) is None and other.masked(3) is None
    assert other.decode(5) is None
    assert Label(K_CODE, delta=4, shift=3).decode(1) is None


def test_framework_seeds():
    assert framework_seeds("wdm") == {1: Label(K_IRP)}
    assert framework_seeds("kmdf")[4] == Label(K_CODE)
    assert framework_seeds("fastio")[2] == Label(K_FASTIO_IN) and framework_seeds("fastio")[6] == Label(K_CODE)
    assert framework_seeds("other") == {}


# ------------------------------------------------------------------- dataflow codes


def test_derived_codes_bypass_the_strict_filter_and_unrelated_constants_are_marked():
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x18, 4)),
        E("IF", 0x20, condition=E("CMP_E", size=4, left=V(RCX, 4), right=C(0x00070000, 4)), true=1, false=2,
          true_address=0x1100),
        E("IF", 0x24, condition=E("CMP_NE", size=4, left=V(RCX, 4), right=C(0x00220000, 4)), true=1, false=2,
          false_address=0x1200),
        E("IF", 0x28, condition=E("CMP_E", size=4, left=V(RDX, 4), right=C(0x9C40E400, 4))),  # unrelated register
    )
    analysis = analyze_function(fn(*body), 8, SEEDS)
    uses = {(u.value, u.context, u.derived): u for u in analysis.candidates}
    first = uses[(0x00070000, "cmp", True)]
    assert first.handler == 0x1100                       # if (code == X) -> the true branch
    assert uses[(0x00220000, "cmp", True)].handler == 0x1200   # if (code != X) -> the false branch
    assert (0x9C40E400, "cmp", False) in uses
    assert analysis.facts.reads_io_control_code


def test_code_through_copies_extensions_and_subtraction_chains():
    t0, t1 = reg("t0", 50), reg("t1", 51)
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=E("ZX", src=LOAD(V(IOSL), 0x18, 4))),
        E("SET_VAR", 0x18, dest=t0, src=E("SUB", size=4, left=V(RCX, 4), right=C(0x222000, 4))),
        E("IF", 0x1C, condition=E("CMP_E", size=4, left=V(t0, 4), right=C(0, 4))),
        E("SET_VAR", 0x20, dest=t1, src=E("ADD", size=4, left=V(t0, 4), right=C(0xFFFFFFFC, 4))),
        E("IF", 0x24, condition=E("CMP_E", size=4, left=V(t1, 4), right=C(4, 4))),
        E("SET_VAR", 0x28, dest=RBX, src=E("ADD", left=C(-0x10), right=V(RCX))),
        E("IF", 0x2C, condition=E("CMP_E", left=V(RBX), right=C(0x222000))),
    )
    found = {(u.value, u.context) for u in analyze_function(fn(*body), 8, SEEDS).candidates if u.derived}
    # t1 = t0 - 4 is the next step of the compiler's chain, so 0x222004 is the next switch base
    assert found == {(0x222000, "sub"), (0x222004, "sub"), (0x222000, "cmp"), (0x222008, "cmp"), (0x222010, "cmp")}


def test_relational_compares_get_their_own_context():
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x18, 4)),
        E("IF", 0x20, condition=E("CMP_UGT", size=4, left=V(RCX, 4), right=C(0x222010, 4))),
    )
    (use,) = analyze_function(fn(*body), 8, SEEDS).candidates
    assert (use.value, use.context, use.derived) == (0x222010, "range", True)


def test_function_number_dispatch_and_partials():
    func_var, dev_var, meth = reg("fn", 60), reg("dev", 61), reg("m", 62)
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x18, 4)),
        E("SET_VAR", 0x18, dest=dev_var, src=E("LSR", left=V(RCX, 4), right=C(16))),
        E("IF", 0x1C, condition=E("CMP_NE", left=V(dev_var), right=C(0x8000))),
        E("SET_VAR", 0x20, dest=func_var, src=E("AND", left=E("LSR", left=V(RCX, 4), right=C(2)), right=C(0xFFF))),
        E("SWITCH", 0x30, condition=V(func_var), cases=(
            E("CASE", 0x40, values=(C(0x900),), body=E("BLOCK", 0x44, body=())),
        )),
        E("SET_VAR", 0x50, dest=meth, src=E("AND", left=C(3), right=V(RCX, 4))),
        E("IF", 0x54, condition=E("CMP_E", left=V(meth), right=C(0))),
    )
    analysis = analyze_function(fn(*body), 8, SEEDS)
    kinds = {(p.kind, p.value) for p in analysis.partials}
    assert {("device", 0x8000), ("function", 0x900), ("method", 0)} <= kinds
    (use,) = [u for u in analysis.candidates if u.context == "function"]
    assert use.value == 0x900 and use.derived and use.handler == 0x44


def test_hlil_switch_cases_map_to_their_branch_with_facts():
    rcx = RCX
    body = E("BLOCK", 0x10, body=(
        E("VAR_INIT", 0x14, dest=IOSL, src=E("DEREF_FIELD", src=V(IRP), offset=0xB8)),
        E("VAR_INIT", 0x18, dest=rcx, src=E("STRUCT_FIELD", size=4, src=E("DEREF_FIELD", src=V(IOSL), offset=0x10),
                                           offset=0x8)),
        E("SWITCH", 0x20, condition=V(rcx, 4), cases=(
            E("CASE", 0x30, values=(C(0x222000, 4),), body=E("BLOCK", 0x34, body=(
                E("IF", 0x38, condition=E("CMP_ULT", left=E("DEREF_FIELD", src=V(IOSL), offset=0x10), right=C(0x18)),
                  true=E("RET", 0x3C), false=E("NOP")),
                E("CALL", 0x40, dest=P(0x5000), params=(E("DEREF_FIELD", src=V(IRP), offset=0x18),)),
            ))),
            E("CASE", 0x50, values=(C(0x222004, 4), C(0x222008, 4)), body=E("BLOCK", 0x54, body=(
                E("CALL", 0x58, dest=I(0x9000, "ProbeForRead"), params=(E("DEREF_FIELD", src=V(IOSL), offset=0x20),)),
            ))),
        )),
    ))
    analysis = analyze_function(fn(body), 8, SEEDS)
    by_value = {u.value: u for u in analysis.candidates}
    first = by_value[0x222000]
    assert first.derived and first.handler == 0x34 and first.callee == 0x5000
    assert first.branch == BranchFacts(input_length_checks=(0x18,), uses_system_buffer=True)
    second = by_value[0x222008]
    assert second.handler == 0x54 and second.branch.probes == ("ProbeForRead",)
    assert second.branch.uses_user_pointer and second.callee is None
    facts = analysis.facts
    assert facts.compares_input_length and facts.reads_system_buffer and facts.reads_type3_input_buffer
    assert facts.probed_kinds == frozenset({K_TYPE3}) and analysis.local_probe


def test_hlil_if_true_branch_and_mlil_condition_variables():
    cond = reg("cond:0", 70)
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x18, 4)),
        E("SET_VAR", 0x18, dest=cond, src=E("CMP_E", size=4, left=V(RCX, 4), right=C(0x22200C, 4))),
        E("IF", 0x1C, condition=V(cond), true=3, false=4, true_address=0x1400),
        E("SET_VAR", 0x20, dest=cond, src=C(0)),
        E("IF", 0x24, condition=V(cond), true=5, false=6, true_address=0x1500),   # cond no longer a compare
        E("IF", 0x28, condition=E("CMP_E", size=4, left=V(RCX, 4), right=C(0x222010, 4)),
          true=E("BLOCK", 0x2C, body=(E("CALL", 0x30, dest=P(0x6000), params=()),)), false=E("NOP")),
    )
    by_value = {u.value: u for u in analyze_function(fn(*body), 8, SEEDS).candidates}
    assert by_value[0x22200C].handler == 0x1400
    assert by_value[0x222010].handler == 0x2C and by_value[0x222010].callee == 0x6000


def test_kmdf_seeds_and_wdf_out_parameters():
    queue, request, out_len, in_len, code = (reg(n, 80 + i) for i, n in enumerate(
        ["Queue", "Request", "OutputBufferLength", "InputBufferLength", "IoControlCode"]))
    buf = stack("buffer", -0x30)
    length = stack("length", -0x38)
    params = stack("params", -0x80)
    wdf = {0x100: "WdfRequestRetrieveUnsafeUserInputBuffer", 0x120: "WdfRequestGetParameters",
           0x140: "WdfRequestRetrieveInputBuffer", 0x160: "WdfRequestProbeAndLockUserBufferForRead"}
    table_call = E("LOAD", src=P(0x5100))
    body = (
        E("IF", 0x10, condition=E("CMP_E", size=4, left=V(code, 4), right=C(0x222003, 4))),
        E("IF", 0x14, condition=E("CMP_ULT", left=V(in_len), right=C(8))),
        E("CALL", 0x100, output=(), dest=table_call, params=(C(0), V(request), C(0), E("ADDRESS_OF", src=buf),
                                                              E("ADDRESS_OF", src=length))),
        E("SET_VAR", 0x104, dest=RAX, src=LOAD(V(buf))),                              # deref of the unsafe buffer
        E("CALL", 0x120, output=(), dest=table_call, params=(C(0), V(request), E("ADDRESS_OF", src=params))),
        E("SET_VAR", 0x124, dest=RBX, src=E("VAR_FIELD", src=params, offset=0x18)),     # params.IoControlCode
        E("IF", 0x128, condition=E("CMP_E", left=V(RBX, 4), right=C(0x222007, 4))),
        E("SET_VAR", 0x12C, dest=RCX, src=E("VAR_FIELD", src=params, offset=0x20)),     # Type3InputBuffer
        E("CALL", 0x140, output=(), dest=table_call, params=(C(0), V(request), C(0), V(RDX), V(R8))),
        E("CALL", 0x160, output=(), dest=table_call, params=(C(0), V(request), V(RCX), C(8), V(R9))),
    )
    analysis = analyze_function(fn(*body, params=(queue, request, out_len, in_len, code)), 8,
                                framework_seeds("kmdf"), wdf_calls=wdf)
    facts = analysis.facts
    derived = {u.value for u in analysis.candidates if u.derived}
    assert derived == {0x222003, 0x222007}
    assert facts.compares_input_length
    assert K_UNSAFE_IN in facts.user_pointer_sources and facts.reads_type3_input_buffer
    assert facts.zero_min_size_retrievals == frozenset({"WdfRequestRetrieveInputBuffer"})
    assert K_TYPE3 in facts.probed_kinds and analysis.local_probe
    assert {"WdfRequestGetParameters", "WdfRequestProbeAndLockUserBufferForRead"} <= facts.referenced_names


def test_wdm_get_irp_output_becomes_an_irp():
    request = reg("Request", 90)
    body = (
        E("CALL", 0x200, output=(RAX,), dest=E("LOAD", src=P(0x5100)), params=(C(0), V(request))),
        E("SET_VAR", 0x204, dest=RBX, src=LOAD(V(RAX), 0x70)),                         # Irp->UserBuffer
        E("SET_VAR", 0x208, dest=RCX, src=LOAD(LOAD(V(RAX), 0xB8), 0x20)),           # Type3InputBuffer
    )
    analysis = analyze_function(fn(*body, params=(reg("Device", 91), request)), 8, {},
                                wdf_calls={0x200: "WdfRequestWdmGetIrp"})
    assert analysis.facts.reads_user_buffer and analysis.facts.reads_type3_input_buffer
    assert dict(analysis.sources) == {K_TYPE3: 0x208, K_USER_BUFFER: 0x204}


def test_fastio_buffers_lengths_and_copies():
    params = tuple(reg(n, 100 + i) for i, n in enumerate(
        ["FileObject", "Wait", "InputBuffer", "InputBufferLength", "OutputBuffer", "OutputBufferLength",
         "IoControlCode", "IoStatus", "DeviceObject"]))
    body = (
        E("CALL", 0x10, output=(), dest=I(0x9000, "memcpy"), params=(V(RAX), V(params[2]), V(params[3]))),
        E("STORE", 0x14, dest=V(params[4]), src=C(0)),
        E("IF", 0x18, condition=E("CMP_E", size=4, left=V(params[6], 4), right=C(0x9C402000, 4))),
    )
    analysis = analyze_function(fn(*body, params=params), 8, framework_seeds("fastio"))
    facts = analysis.facts
    assert facts.copies_with_user_length
    assert facts.user_pointer_sources == frozenset({"fastio_input", "fastio_output"})
    assert [u.value for u in analysis.candidates if u.derived] == [0x9C402000]


def test_information_leak_mdl_and_requestor_mode():
    mdl = reg("mdl", 110)
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RDX, src=LOAD(V(IOSL), 0x08, 4)),                    # OutputBufferLength
        E("STORE", 0x18, dest=E("ADD", left=V(IRP), right=C(0x38)), src=V(RDX)),      # IoStatus.Information
        E("SET_VAR", 0x1C, dest=mdl, src=LOAD(V(IRP), 0x08)),
        E("IF", 0x20, condition=E("CMP_E", left=V(mdl), right=C(0))),
        E("SET_VAR", 0x24, dest=R8, src=LOAD(V(IRP), 0x40, 1)),                       # RequestorMode
        E("STORE", 0x28, dest=LOAD(V(IRP), 0x18), src=C(1)),                          # *(SystemBuffer) = 1
    )
    facts = analyze_function(fn(*body), 8, SEEDS).facts
    assert facts.information_from_length and facts.mdl_null_checked and facts.checks_requestor_mode
    assert facts.reads_mdl_address and facts.reads_system_buffer and not facts.compares_length


def test_inline_probes_constant_and_symbol_limits():
    limit = reg("limit", 120)
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x20)),
        E("IF", 0x18, condition=E("CMP_UGE", left=V(RCX), right=C(0x7FFFFFFF0000))),
        E("SET_VAR", 0x1C, dest=limit, src=E("LOAD", src=I(0x9008, "MmUserProbeAddress"))),
        E("SET_VAR", 0x20, dest=RDX, src=LOAD(V(IRP), 0x70)),
        E("IF", 0x24, condition=E("CMP_UGE", left=V(RDX), right=V(limit))),
    )
    analysis = analyze_function(fn(*body), 8, SEEDS)
    assert analysis.facts.inline_probe and analysis.local_probe
    assert analysis.facts.probed_kinds == frozenset({K_TYPE3, K_USER_BUFFER})
    only_constant = analyze_function(fn(E("IF", 0x30, condition=E("CMP_UGT", left=V(RAX), right=C(0x7FFF0000)))),
                                     4, {})
    assert only_constant.facts.inline_probe and not only_constant.facts.probed_kinds


def test_flows_to_callees_and_intrinsics():
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x20)),
        E("CALL", 0x18, output=(), dest=P(0x4000), params=(V(IRP), V(IOSL), V(RCX), C(5))),
        E("CALL", 0x1C, output=(), dest=V(RAX), params=(V(RCX),)),                     # indirect: counts as a use
        E("INTRINSIC", 0x20, output=(RAX, RDX), intrinsic="__rdmsr", params=(V(RCX),)),
        E("SET_VAR", 0x24, dest=RBX, src=V(RAX)),
    )
    analysis = analyze_function(fn(*body), 8, SEEDS)
    flows = {(f.target, f.index, f.label.kind) for f in analysis.flows}
    assert flows == {(0x4000, 0, "irp"), (0x4000, 1, "iosl"), (0x4000, 2, "type3")}
    assert analysis.callees == (0x4000,)
    assert analysis.facts.intrinsics == frozenset({"__rdmsr"})


def test_table_references_indexed_and_induction():
    index, scaled, ptr = reg("i", 130), reg("off", 131), reg("p", 132)
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x18, 4)),
        E("SET_VAR", 0x18, dest=scaled, src=E("MUL", left=V(index), right=C(0x18))),
        E("IF", 0x1C, condition=E("CMP_E", size=4, left=V(RCX, 4),
                                  right=E("LOAD", size=4, src=E("ADD", left=E("ADD", left=V(scaled), right=P(0x140003000)),
                                                                  right=C(8))))),
        E("SET_VAR", 0x20, dest=ptr, src=P(0x140004000)),
        E("IF", 0x24, condition=E("CMP_E", size=4, left=E("LOAD", size=4, src=V(ptr)), right=V(RCX, 4))),
        E("SET_VAR", 0x28, dest=ptr, src=E("ADD", left=V(ptr), right=C(0x10))),
    )
    tables = analyze_function(fn(*body), 8, SEEDS).tables
    assert [(t.base, t.stride, t.code_offset) for t in tables] == [(0x140003000, 0x18, 8), (0x140004000, 0x10, 0)]


def test_set_var_field_and_split_kill_labels():
    lo, hi = reg("lo", 140), reg("hi", 141)
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(IOSL), 0x18, 4)),
        E("SET_VAR_FIELD", 0x18, dest=RCX, offset=0, src=C(1, 1)),
        E("IF", 0x1C, condition=E("CMP_E", size=4, left=V(RCX, 4), right=C(0x222003, 4))),
        E("SET_VAR_SPLIT", 0x20, high=hi, low=lo, src=LOAD(V(IOSL), 0x18)),
        E("IF", 0x24, condition=E("CMP_E", size=4, left=V(lo, 4), right=C(0x222007, 4))),
    )
    uses = analyze_function(fn(*body), 8, SEEDS).candidates
    assert all(not u.derived for u in uses)


def test_stack_variables_carry_labels():
    slot = stack("var_18", -0x18)
    body = (
        iosl_prologue(),
        E("SET_VAR", 0x14, dest=slot, src=LOAD(V(IOSL), 0x18, 4)),
        E("IF", 0x18, condition=E("CMP_E", size=4, left=V(slot, 4), right=C(0x222003, 4))),
        E("CALL", 0x1C, output=(slot,), dest=P(0x7000), params=()),
        E("IF", 0x20, condition=E("CMP_E", size=4, left=V(slot, 4), right=C(0x222007, 4))),
    )
    uses = {u.value: u.derived for u in analyze_function(fn(*body), 8, SEEDS).candidates}
    assert uses == {0x222003: True, 0x222007: False}


def test_stack_irp_parameter_x86():
    irp = stack("arg_8", 8)
    body = (
        E("SET_VAR", 0x10, dest=RAX, src=LOAD(V(irp, 4), 0x60, 4)),
        E("SET_VAR", 0x14, dest=RCX, src=LOAD(V(RAX, 4), 0x0C, 4)),
        E("IF", 0x18, condition=E("CMP_E", size=4, left=V(RCX, 4), right=C(0x222003, 4))),
        E("STORE", 0x1C, dest=E("ADD", left=V(irp, 4), right=C(0x1C, 4)), src=LOAD(V(RAX, 4), 0x04, 4)),
    )
    analysis = analyze_function(fn(*body, params=(stack("arg_4", 4), irp)), 4, SEEDS)
    assert [u.value for u in analysis.candidates if u.derived] == [0x222003]
    assert analysis.facts.information_from_length


def test_hlil_assign_store_through_raw_pointer():
    body = E("BLOCK", 0x10, body=(
        E("ASSIGN", 0x14, dest=E("DEREF", src=V(RAX)), src=C(0)),
        E("ASSIGN", 0x18, dest=V(RBX), src=V(RAX)),
    ))
    seeds = {0: Label(K_FASTIO_IN)}
    analysis = analyze_function(ILFunction(0, "f", (RAX,), (body,)), 8, seeds)
    assert dict(analysis.sources) == {K_FASTIO_IN: 0x14}


def test_truncation_and_bad_inputs():
    deep = C(1)
    for _ in range(20):
        deep = E("NEG", src=deep)
    analysis = analyze_function(fn(*([E("NOP", i) for i in range(50)])), 8, SEEDS, max_nodes=10)
    assert analysis.truncated
    assert analyze_function([E("NOP"), "junk"], 8).candidates == ()
    assert analyze_function("junk", 8).facts == HandlerFacts()
    assert analyze_function(E("CMP_E", left=V(RAX), right=C(0x222003))).candidates[0] == ConstantUse(
        0x222003, 0, "cmp", False)
    for bad_seeds in ({True: Label(K_IRP)}, {9: Label(K_IRP)}, {1: "x"}, {-1: Label(K_IRP)}):
        assert analyze_function(fn(iosl_prologue()), 8, bad_seeds).facts == HandlerFacts()  # type: ignore[arg-type]
    with pytest.raises(Exception):
        analyze_function(fn(), 3)


def test_handler_facts_merge_union_and_names():
    a = HandlerFacts(reads_user_buffer=True, probed_kinds=frozenset({"type3"}), functions_analyzed=2,
                     probe_sites=frozenset({1}))
    b = HandlerFacts(compares_input_length=True, intrinsics=frozenset({"__wrmsr"}), probe_sites=frozenset({2}))
    merged = a.merge(b)
    assert merged.reads_user_buffer and merged.compares_input_length and merged.compares_length
    assert merged.probed_kinds == frozenset({"type3"}) and merged.intrinsics == frozenset({"__wrmsr"})
    assert merged.functions_analyzed == 3 and merged.probe_sites == frozenset({1, 2})
    assert not HandlerFacts().compares_length
    assert a.with_names(["__imp_X", 3]).referenced_names == frozenset({"X"})  # type: ignore[list-item]


def test_max_results_bounds_candidates():
    body = tuple(E("IF", i, condition=E("CMP_E", size=4, left=V(RAX, 4), right=C(0x222000 + 4 * i, 4)))
                 for i in range(1, 30))
    assert len(analyze_function(fn(*body), 8, {}, max_results=5).candidates) == 5
    assert len([u for u in analyze_function(fn(*body), 8, {}, max_results=5).candidates if u.value]) == 5
    assert K_IN_LEN == "in_len"


def test_hlil_or_condition_maps_every_code():
    """Synthetic HLIL ``if (code == 0x9c402404 || code == 0x9c402408 || code > 9)`` with the code
    read through ``Irp->Tail.Overlay.CurrentStackLocation`` (the shape HLIL gives that access)."""
    overlay = reg("Overlay", 150)
    body = E("BLOCK", 0x10, body=(
        E("VAR_INIT", 0x14, dest=overlay, src=E("STRUCT_FIELD", src=E("DEREF_FIELD", src=V(IRP), offset=0x78),
                                              offset=0x40)),
        E("VAR_INIT", 0x18, dest=RCX, src=E("DEREF", size=4, src=E("ADD", left=V(overlay), right=C(0x18)))),
        E("IF", 0x20, condition=E("OR", left=E("CMP_E", 0x20, left=V(RCX, 4), right=C(0x9C402404, 4)),
                                  right=E("OR", left=E("CMP_E", 0x20, left=V(RCX, 4), right=C(0x9C402408, 4)),
                                          right=E("CMP_UGT", left=V(RCX, 4), right=C(9)))),
          true=E("BLOCK", 0x24, body=(E("CALL", 0x28, dest=P(0x7000), params=()),)), false=E("NOP")),
    ))
    uses = {u.value: u for u in analyze_function(fn(body), 8, SEEDS).candidates if u.derived}
    assert set(uses) == {0x9C402404, 0x9C402408}
    assert uses[0x9C402404].handler == uses[0x9C402408].handler == 0x24 and uses[0x9C402408].callee == 0x7000
