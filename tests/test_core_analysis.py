from __future__ import annotations

import time

import pytest

from _perf import check_budget
from driver_triage.core.analysis import (
    AliasCall,
    HandlerFacts,
    analyze_handler,
    collect_ioctl_candidates,
    direct_callees,
    normalize_import_name,
    resolve_wdf_callbacks,
    scan_driver_object_stores,
    scan_wdf_calls,
)
from driver_triage.core.dispatch import DriverObjectStore, build_dispatch_table
from driver_triage.core.il import (
    ILExpr,
    ILFunction,
    ILVar,
    const_value,
    decompose_address,
    strip_wrappers,
    to_signed64,
    var_of,
    walk,
)
from driver_triage.core.ioctl import is_plausible_ioctl
from driver_triage.core.wdf import wdf_table_offset


def E(op, address=0, size=0, **fields):
    return ILExpr(op, tuple(fields.items()), address, size)


def V(var, size=8):
    # Binary Ninja's MLIL_VAR/HLIL_VAR name their operand "var" (some versions use "src")
    return E("VAR", size=size, var=var)


def C(value, size=8):
    return E("CONST", size=size, constant=value)


def P(value, name=None):
    fields = {"constant": value}
    if name is not None:
        fields["name"] = name
    return E("CONST_PTR", size=8, **fields)


def reg(name, storage):
    return ILVar(f"register:0:{storage}", name, "register", storage)


def stack(name, offset):
    return ILVar(f"stack:0:{offset}", name, "stack", offset)


ARG1, ARG2, RAX, RBX, RCX, RDX, R8 = (reg(n, i) for i, n in enumerate(["arg1", "arg2", "rax", "rbx", "rcx", "rdx", "r8"], 1))
TABLE = 0x140005000


# ------------------------------------------------------------------------- IL helpers


def test_const_value_and_wrappers():
    assert const_value(C(5)) == 5
    assert const_value(P(0x10)) == 0x10
    assert const_value(E("IMPORT", constant=0x20)) == 0x20
    assert const_value(E("EXTERN_PTR", constant=0x20, offset=4)) == 0x24
    assert const_value(E("CONST", constant=True)) is None
    assert const_value(V(RAX)) is None
    assert const_value("x") is None
    wrapped = E("ZX", src=E("SX", src=E("LOW_PART", src=C(7))))
    assert strip_wrappers(wrapped) == C(7)
    assert var_of(E("ZX", src=V(RAX))) == RAX
    assert var_of(E("VAR", var=RAX)) == RAX
    assert var_of(E("VAR", src=RAX)) == RAX  # older spelling of the operand
    assert var_of(E("VAR_SSA", src=RAX)) == RAX
    assert var_of(E("VAR", src="x")) is None
    assert var_of(C(1)) is None


def test_decompose_address():
    assert decompose_address(E("ADD", left=V(ARG1), right=C(0x70))) == (V(ARG1), 0x70)
    assert decompose_address(E("ADD", left=C(0x70), right=V(ARG1))) == (V(ARG1), 0x70)
    nested = E("ADD", left=E("ADD", left=V(ARG1), right=C(0x10)), right=C(0x20))
    assert decompose_address(nested) == (V(ARG1), 0x30)
    assert decompose_address(E("SUB", left=V(ARG1), right=C(8))) == (V(ARG1), -8)
    assert decompose_address(E("ADD", left=V(ARG1), right=C(0xFFFFFFFFFFFFFFF8))) == (V(ARG1), -8)
    assert decompose_address(E("ADD", left=P(0x1000), right=C(8))) == (P(0x1000), 8)
    assert decompose_address(E("ADD", left=V(ARG1), right=V(ARG2)))[1] == 0
    assert decompose_address(E("SUB", left=V(ARG1), right=V(ARG2)))[1] == 0
    assert decompose_address(V(ARG1)) == (V(ARG1), 0)
    assert decompose_address(None) is None
    assert to_signed64(0xFFFFFFFFFFFFFFFF) == -1 and to_signed64(5) == 5


def test_walk_is_bounded_and_iterative():
    node = C(1)
    for _ in range(20_000):
        node = E("NEG", address=0, src=node)
    assert sum(1 for _ in walk(node)) == 513  # max_depth 512 below the root
    assert sum(1 for _ in walk(node, max_depth=100_000)) == 20_001
    assert sum(1 for _ in walk(node, max_nodes=10, max_depth=100_000)) == 10
    wide = E("BLOCK", body=tuple(C(i) for i in range(50)))
    assert sum(1 for _ in walk([wide, "junk"])) == 51  # type: ignore[list-item]


def test_walk_inherits_addresses():
    tree = E("IF", address=0x40, condition=E("CMP_E", left=V(RAX), right=C(0x222003)))
    addresses = [address for _, address in walk(tree)]
    assert addresses == [0x40, 0x40, 0x40, 0x40]
    pairs = E("JUMP_TO", address=0x50, dest=V(RAX), targets=((1, E("CONST", constant=2, address=0x60)),))
    assert [n.op for n, _ in walk(pairs)] == ["JUMP_TO", "VAR", "CONST"]


# ----------------------------------------------------------------------- DRIVER_OBJECT


def _driver_entry():
    body = (
        E("SET_VAR", 0x10, dest=RAX, src=P(0x1100)),
        E("STORE", 0x14, dest=E("ADD", left=V(ARG1), right=C(0x70)), src=V(RAX)),          # CREATE
        E("STORE", 0x18, dest=E("ADD", left=V(ARG1), right=C(0x80)), src=V(RAX)),          # CLOSE
        E("STORE_STRUCT", 0x1C, dest=V(ARG1), offset=0xE0, src=P(0x1200)),                 # DEVICE_CONTROL
        E("CALL", 0x20, output=(), dest=P(0x2000), params=(V(ARG1), C(0))),                # helper(DriverObject)
        E("SET_VAR", 0x24, dest=RCX, src=E("LOAD", src=E("ADD", left=V(ARG1), right=C(0x30)))),  # DriverExtension
        E("STORE", 0x28, dest=E("ADD", left=V(RCX), right=C(8)), src=P(0x1500)),           # AddDevice
        E("SET_VAR", 0x2C, dest=RBX, src=V(ARG1)),                                         # alias copy
        E("STORE_STRUCT", 0x30, dest=V(RBX), offset=0x68, src=P(0x1300)),                  # DriverUnload
        E("SET_VAR", 0x34, dest=RBX, src=C(0)),                                            # alias killed
        E("STORE_STRUCT", 0x38, dest=V(RBX), offset=0x88, src=P(0x9999)),
        E("SET_VAR", 0x3C, dest=RAX, src=E("LOAD", src=V(RDX))),                           # rax no longer constant
        E("STORE_STRUCT", 0x40, dest=V(ARG1), offset=0x90, src=V(RAX)),
        E("STORE_STRUCT", 0x44, dest=V(ARG1), offset=0x98, src=C(0)),                      # NULL store
        E("STORE_STRUCT", 0x46, dest=E("LOAD", src=V(ARG1)), offset=0x98, src=P(0x5555)),  # base is not a var
        E("SET_VAR_FIELD", 0x48, dest=RCX, offset=0, src=C(1)),                            # kills ext alias
        E("STORE", 0x4A, dest=E("ADD", left=V(RCX), right=C(8)), src=P(0x1501)),
        E("CALL", 0x4C, output=(ARG1,), dest=P(0x3000), params=()),                         # clobbers arg1
        E("STORE_STRUCT", 0x50, dest=V(ARG1), offset=0xA0, src=P(0x7777)),
    )
    return ILFunction(0x1000, "DriverEntry", (ARG1, ARG2), body)


def test_scan_driver_object_stores_x64():
    scan = scan_driver_object_stores(_driver_entry(), 0, 8)
    assert scan.stores == (
        DriverObjectStore(0x70, 0x1100, 0x14),
        DriverObjectStore(0x80, 0x1100, 0x18),
        DriverObjectStore(0xE0, 0x1200, 0x1C),
        DriverObjectStore(0x08, 0x1500, 0x28, via_extension=True),
        DriverObjectStore(0x68, 0x1300, 0x30),
    )
    assert scan.calls == (AliasCall(0x2000, 0, 0x20),)
    assert [type(e).__name__ for e in scan.events] == [
        "DriverObjectStore", "DriverObjectStore", "DriverObjectStore", "AliasCall", "DriverObjectStore",
        "DriverObjectStore",
    ]
    table = build_dispatch_table(scan.stores, 8)
    assert table.majors == {0: 0x1100, 2: 0x1100, 14: 0x1200}
    assert table.unload == 0x1300 and table.add_device == 0x1500


def test_scan_driver_object_stores_x86_stack_parameter():
    arg_4 = stack("arg_4", 4)
    eax = reg("eax", 10)
    fn = ILFunction(0x401000, "DriverEntry", (arg_4, stack("arg_8", 8)), (
        E("SET_VAR", 0x10, dest=eax, src=V(arg_4, 4)),
        E("STORE", 0x14, dest=E("ADD", left=V(eax, 4), right=C(0x70, 4)), src=E("CONST_PTR", constant=0x401200)),
        E("STORE", 0x18, dest=E("ADD", left=V(eax, 4), right=C(0x34, 4)), src=E("CONST_PTR", constant=0x401300)),
        E("STORE", 0x1C, dest=E("ADD", left=V(eax, 4), right=C(0x38, 4)), src=E("CONST", constant=-0x10)),
    ))
    table = build_dispatch_table(scan_driver_object_stores(fn, 0, 4).stores, 4)
    assert table.handler_for(14) == 0x401200
    assert table.unload == 0x401300
    assert table.handler_for(0) == 0xFFFFFFF0  # negative constants are masked to pointer width


def test_scan_driver_object_stores_bad_arguments():
    fn = _driver_entry()
    assert scan_driver_object_stores(fn, 5, 8).stores == ()
    assert scan_driver_object_stores(fn, -1, 8).stores == ()
    assert scan_driver_object_stores(fn, True, 8).stores == ()  # type: ignore[arg-type]
    assert scan_driver_object_stores(ILFunction(0), 0, 8).events == ()
    with pytest.raises(TypeError):
        scan_driver_object_stores("nope", 0, 8)  # type: ignore[arg-type]


def test_scan_ignores_malformed_statements():
    fn = ILFunction(0, "", (ARG1,), (
        E("SET_VAR", dest="not a var", src=C(1)),
        E("STORE_STRUCT", dest=V(ARG1), offset="x", src=P(1)),
        E("STORE"),
        E("CALL", dest=P(0x10), params="bad"),
        E("CALL", dest=V(RAX), params=(V(ARG1),)),
    ))
    scan = scan_driver_object_stores(fn, 0, 8)
    assert scan.stores == () and scan.calls == ()


# ------------------------------------------------------------------------ KMDF calls


def _load_entry(offset, base=None):
    base = V(RAX) if base is None else base
    return E("LOAD", src=E("ADD", left=base, right=C(offset)))


def test_scan_wdf_calls_patterns():
    guard = 0x140009000
    body = (
        E("SET_VAR", 0x10, dest=RAX, src=E("LOAD", src=P(TABLE))),
        E("CALL", 0x14, output=(), dest=_load_entry(wdf_table_offset("WdfDriverCreate")), params=(V(RCX),)),
        E("CALL", 0x18, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfDeviceCreate")), params=()),
        E("CALL", 0x1C, output=(), dest=_load_entry(wdf_table_offset("WdfIoQueueCreate"), E("LOAD", src=P(TABLE))),
          params=()),
        E("SET_VAR", 0x20, dest=RCX, src=_load_entry(wdf_table_offset("WdfDeviceCreateSymbolicLink"))),
        E("SET_VAR", 0x22, dest=RDX, src=V(RCX)),
        E("CALL", 0x24, output=(), dest=V(RDX), params=()),
        E("SET_VAR", 0x28, dest=R8, src=_load_entry(wdf_table_offset("WdfRequestComplete"))),
        E("CALL", 0x2C, output=(), dest=E("LOAD", src=P(guard)), params=()),                     # CFG dispatch
        E("CALL", 0x30, output=(), dest=E("LOAD", src=P(guard)), params=()),                     # no pending entry
        E("CALL", 0x34, output=(), dest=_load_entry(3), params=()),                               # misaligned
        E("CALL", 0x38, output=(), dest=_load_entry(458 * 8), params=()),                         # past the table
        E("CALL", 0x3C, output=(), dest=_load_entry(-8), params=()),                              # negative
        E("SET_VAR", 0x40, dest=RBX, src=V(RAX)),                                                 # table copy
        E("CALL", 0x44, output=(RAX,), dest=_load_entry(0, V(RBX)), params=()),                    # entry 0
        E("CALL", 0x48, output=(), dest=_load_entry(0x258), params=()),                           # rax clobbered
    )
    fn = ILFunction(0x2000, "f", (), body)
    calls = scan_wdf_calls(fn, TABLE, 8, guard_targets=[guard, True, "x"])  # type: ignore[list-item]
    assert [(c.address, c.name) for c in calls] == [
        (0x14, "WdfDriverCreate"), (0x18, "WdfDeviceCreate"), (0x1C, "WdfIoQueueCreate"),
        (0x24, "WdfDeviceCreateSymbolicLink"), (0x2C, "WdfRequestComplete"), (0x44, "WdfChildListCreate"),
    ]
    assert calls[0].params == (V(RCX),) and calls[0].statement_index == 1
    limited = scan_wdf_calls(fn, TABLE, 8, func_count=100)
    assert [c.name for c in limited] == ["WdfDeviceCreate", "WdfDeviceCreateSymbolicLink", "WdfChildListCreate"]
    assert scan_wdf_calls(fn, TABLE + 8, 8) == ()
    with pytest.raises(Exception):
        scan_wdf_calls(fn, TABLE, 3)


def test_scan_wdf_calls_x86_offsets():
    eax = reg("eax", 20)
    fn = ILFunction(0x401000, "", (), (
        E("SET_VAR", 0x10, dest=eax, src=E("LOAD", src=E("CONST_PTR", constant=0x405000))),
        E("CALL", 0x14, output=(), dest=E("LOAD", src=E("ADD", left=V(eax, 4), right=C(0x12C, 4))), params=()),
    ))
    assert [c.name for c in scan_wdf_calls(fn, 0x405000, 4)] == ["WdfDeviceCreate"]


def test_resolve_wdf_callbacks():
    var_c8 = stack("var_c8", -0xC8)   # WDF_IO_QUEUE_CONFIG (0x60 bytes: -0xC8 .. -0x68)
    var_a0 = stack("var_a0", -0xA0)   # its EvtIoDeviceControl member (+0x28)
    var_28 = stack("var_28", -0x28)   # WDF_DRIVER_CONFIG (0x20 bytes: -0x28 .. -0x08)
    var_20 = stack("var_20", -0x20)
    globals_var = reg("globals", 30)
    body = (
        E("SET_VAR", 0x10, dest=RAX, src=E("LOAD", src=P(TABLE))),
        # WDF_DRIVER_CONFIG written through SET_VAR_FIELD on a merged variable
        E("SET_VAR", 0x14, size=4, dest=var_28, src=C(0x20, 4)),
        E("SET_VAR_FIELD", 0x18, size=8, dest=var_28, offset=8, src=P(0x3100)),
        E("SET_VAR", 0x1C, dest=R8, src=E("ADDRESS_OF", src=var_28)),
        E("CALL", 0x20, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfDriverCreate")),
          params=(V(globals_var), V(ARG1), V(ARG2), C(0), V(R8), C(0))),
        # WDF_IO_QUEUE_CONFIG: zeroed, Size set, EvtIoDeviceControl via a register constant
        E("SET_VAR", 0x24, size=16, dest=var_c8, src=C(0)),
        E("SET_VAR", 0x28, size=4, dest=var_c8, src=C(0x60, 4)),
        E("SET_VAR", 0x2C, dest=RDX, src=P(0x3200)),
        E("SET_VAR", 0x30, size=8, dest=var_a0, src=V(RDX)),
        E("CALL", 0x34, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(V(globals_var), V(RBX), E("ADDRESS_OF", src=var_c8), C(0), C(0))),
        # Second queue: fields written through a pointer (STORE / STORE_STRUCT) and ADDRESS_OF_FIELD
        E("SET_VAR", 0x38, dest=RCX, src=E("ADDRESS_OF", src=var_c8)),
        E("STORE_STRUCT", 0x3C, size=8, dest=V(RCX), offset=0x30, src=P(0x3300)),
        E("STORE", 0x40, size=8, dest=E("ADD", left=V(RCX), right=C(0x28)), src=P(0x3400)),
        E("STORE", 0x42, size=8, dest=E("ADD", left=V(RCX), right=C(0x38)), src=C(0x10)),   # too small for code
        E("CALL", 0x44, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(V(globals_var), V(RBX), E("ADDRESS_OF_FIELD", src=var_c8, offset=0), C(0), C(0))),
        # Direct callback parameter
        E("CALL", 0x48, output=(), dest=E("LOAD_STRUCT", src=V(RAX),
                                         offset=wdf_table_offset("WdfDeviceInitSetIoInCallerContextCallback")),
          params=(V(globals_var), V(RBX), P(0x3500))),
        # Overwritten by a wide zero store before the call: no callback
        E("SET_VAR", 0x4C, size=8, dest=var_20, src=P(0x3600)),
        E("SET_VAR", 0x50, size=16, dest=var_28, src=C(0)),
        E("CALL", 0x54, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfDriverCreate")),
          params=(V(globals_var), V(ARG1), V(ARG2), C(0), E("ADDRESS_OF", src=var_28), C(0))),
        # Too few parameters / unknown pointer
        E("CALL", 0x58, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(V(globals_var),)),
        E("CALL", 0x5C, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(V(globals_var), V(RBX), V(RDX), C(0), C(0))),
    )
    fn = ILFunction(0x2000, "DriverEntry", (ARG1, ARG2), body)
    calls = scan_wdf_calls(fn, TABLE, 8)
    hits = resolve_wdf_callbacks(fn, calls, 8)
    assert [(h.name, h.target, h.source, h.call_address) for h in hits] == [
        ("EvtDriverDeviceAdd", 0x3100, "WdfDriverCreate", 0x20),
        ("EvtIoDeviceControl", 0x3200, "WdfIoQueueCreate", 0x34),
        ("EvtIoDeviceControl", 0x3400, "WdfIoQueueCreate", 0x44),
        ("EvtIoInternalDeviceControl", 0x3300, "WdfIoQueueCreate", 0x44),
        ("EvtIoInCallerContext", 0x3500, "WdfDeviceInitSetIoInCallerContextCallback", 0x48),
    ]
    assert resolve_wdf_callbacks(fn, (), 8) == ()


def test_resolve_wdf_callbacks_partial_register_write_kills_constant():
    var_c8 = stack("var_c8", -0xC8)
    var_a0 = stack("var_a0", -0xA0)
    fn = ILFunction(0, "", (), (
        E("SET_VAR", dest=RAX, src=E("LOAD", src=P(TABLE))),
        E("SET_VAR", dest=RDX, src=P(0x3200)),
        E("SET_VAR_FIELD", size=4, dest=RDX, offset=0, src=C(7, 4)),   # rdx no longer the function pointer
        E("SET_VAR", size=8, dest=var_a0, src=V(RDX)),
        E("CALL", 0x10, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(C(0), C(0), E("ADDRESS_OF", src=var_c8), C(0), C(0))),
    ))
    assert resolve_wdf_callbacks(fn, scan_wdf_calls(fn, TABLE, 8), 8) == ()


def test_resolve_wdf_callbacks_major_from_low_sub_register_write():
    r9 = reg("r9", 40)
    wdf_call = E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfDeviceInitAssignWdmIrpPreprocessCallback"))
    fn = ILFunction(0, "", (), (
        E("SET_VAR", dest=RAX, src=E("LOAD", src=P(TABLE))),
        E("SET_VAR_FIELD", size=1, dest=r9, offset=0, src=C(0x1B, 1)),     # mov r9b, 0x1b (IRP_MJ_PNP)
        E("CALL", 0x10, output=(), dest=wdf_call, params=(C(0), C(0), P(0x140003300), V(r9), C(0), C(0))),
        E("SET_VAR_FIELD", size=1, dest=r9, offset=1, src=C(0x0E, 1)),     # high byte: not the register's value
        E("CALL", 0x14, output=(), dest=wdf_call, params=(C(0), C(0), P(0x140003400), V(r9), C(0), C(0))),
    ))
    hits = resolve_wdf_callbacks(fn, scan_wdf_calls(fn, TABLE, 8), 8)
    assert [(h.name, h.target, h.call_address, h.major) for h in hits] == [
        ("EvtDeviceWdmIrpPreprocess", 0x140003300, 0x10, 0x1B),
        ("EvtDeviceWdmIrpPreprocess", 0x140003400, 0x14, None),
    ]


def test_resolve_wdf_callbacks_stays_bounded_with_many_stores_and_zero_fills():
    zero = P(0x140009000, "RtlZeroMemory")
    slots = [stack(f"v{i}", -0x100000 + 8 * i) for i in range(20_000)]
    var_c8 = stack("var_c8", -0xC8)
    var_a0 = stack("var_a0", -0xA0)
    body = [E("SET_VAR", 0x10, dest=RAX, src=E("LOAD", src=P(TABLE)))]
    body += [E("SET_VAR", 0x100, size=8, dest=slot, src=C(0x140003000 + i)) for i, slot in enumerate(slots)]
    body += [E("CALL", 0x200, output=(), dest=zero, params=(E("ADDRESS_OF", src=slot), C(8))) for slot in slots]
    body += [
        E("SET_VAR", 0x300, size=4, dest=var_c8, src=C(0x60, 4)),
        E("SET_VAR", 0x304, size=8, dest=var_a0, src=P(0x140003200)),
        E("CALL", 0x308, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(C(0), C(0), E("ADDRESS_OF", src=var_c8), C(0), C(0))),
    ]
    fn = ILFunction(0x2000, "AddDevice", (), tuple(body))
    started = time.perf_counter()
    hits = resolve_wdf_callbacks(fn, scan_wdf_calls(fn, TABLE, 8), 8)
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)
    assert [(h.name, h.target) for h in hits] == [("EvtIoDeviceControl", 0x140003200)]
    # a zero fill still clears the configuration it covers (the stack map is walked either way)
    cleared = ILFunction(0x2000, "AddDevice", (), tuple(body[:1] + body[-3:-1] + [
        E("CALL", 0x306, output=(), dest=zero, params=(E("ADDRESS_OF", src=var_c8), C(0x60))), body[-1]]))
    assert resolve_wdf_callbacks(cleared, scan_wdf_calls(cleared, TABLE, 8), 8) == ()


def test_resolve_wdf_callbacks_ignores_non_stack_addresses():
    fn = ILFunction(0, "", (), (
        E("SET_VAR", dest=RAX, src=E("LOAD", src=P(TABLE))),
        E("CALL", 0x10, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(C(0), C(0), E("ADDRESS_OF", src=RCX), C(0), C(0))),
        E("CALL", 0x14, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(C(0), C(0), E("ADDRESS_OF_FIELD", src=stack("v", -8), offset="x"), C(0), C(0))),
        E("CALL", 0x18, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset("WdfIoQueueCreate")),
          params=(C(0), C(0), E("ADD", left=V(RDX), right=V(RCX)), C(0), C(0))),
    ))
    assert resolve_wdf_callbacks(fn, scan_wdf_calls(fn, TABLE, 8), 8) == ()


# ------------------------------------------------------------------- IOCTL candidates


def test_collect_ioctl_candidates_contexts():
    tree = E("BLOCK", 0x100, body=(
        E("IF", 0x110, condition=E("CMP_E", size=4, left=V(RAX, 4), right=C(0x222003, 4))),
        E("IF", 0x120, condition=E("CMP_NE", size=4, left=C(0x222007, 4), right=V(RAX, 4))),
        E("IF", 0x130, condition=E("CMP_UGT", size=4, left=V(RAX, 4), right=C(0x22200F, 4))),
        E("SWITCH", 0x140, condition=V(RAX, 4), cases=(
            E("CASE", 0x150, values=(C(0x9C40E400, 4), C(0x80002048, 4)), body=E("NOP")),
            E("CASE", 0x160, values=(C(3, 4),), body=E("NOP")),
        )),
        E("SET_VAR", 0x170, dest=RCX, src=E("SUB", size=4, left=V(RAX, 4), right=C(0x222010, 4))),
        E("SET_VAR", 0x180, dest=RCX, src=E("ADD", size=4, left=V(RAX, 4), right=C(0xFFDDDFE4, 4))),
        E("IF", 0x190, condition=E("CMP_E", size=8, left=V(RAX), right=C(-0x63BF1C00 + 0x100))),
        E("IF", 0x1A0, condition=E("CMP_E", left=C(0x222003), right=C(0x222003))),           # const vs const
        E("IF", 0x1B0, condition=E("CMP_E", left=V(RAX, 4), right=C(0xC0000022, 4))),        # NTSTATUS
        E("IF", 0x1C0, condition=E("CMP_E", left=V(RAX, 2), right=C(0x2003, 2))),            # 16-bit compare
        E("IF", 0x1D0, condition=E("FCMP_E", left=V(RAX), right=C(0x222003))),
    ))
    found = [(c.value, c.address, c.context) for c in collect_ioctl_candidates(tree)]
    assert found == [
        (0x00222003, 0x110, "cmp"),
        (0x00222007, 0x120, "cmp"),
        (0x0022200F, 0x130, "range"),  # relational compare: kept apart, needs corroboration
        (0x00222010, 0x170, "sub"),
        (0x0022201C, 0x180, "sub"),
        (0x80002048, 0x150, "case"),
        (0x9C40E400, 0x150, "case"),
        (0x9C40E500, 0x190, "cmp"),
    ]
    permissive = {c.value for c in collect_ioctl_candidates(tree, strict=False)}
    assert 0xC0000022 in permissive
    assert collect_ioctl_candidates(ILFunction(0, body=(tree,))) == collect_ioctl_candidates(tree)
    assert len(collect_ioctl_candidates(tree, max_results=2)) == 2


def test_subtraction_chains_are_folded_like_mlil():
    """Synthetic MLIL in the shape a compiler gives a ``switch`` lowered to a chain of
    subtractions (each compare tests the remaining delta, a temporary keeps the old value)::

        code = [stack + 0x18].d ; t0 = code ; rest1 = code - 0x9c402000
        if (t0 == 0x9c402000) ; t1 = rest1 ; rest2 = rest1 - 0x10404
        if (t1 == 0x10404) ; t2 = rest2 ; rest3 = rest2 - 4
        if (t2 == 4) ; cond = rest3 == 0x138
    """
    stack, code, rest1, rest2, rest3 = (reg(n, 100 + i) for i, n in enumerate(["stack", "code", "rest1", "rest2",
                                                                                "rest3"]))
    t0, t1, t2, cond = (reg(n, 200 + i) for i, n in enumerate(["t0", "t1", "t2", "cond"]))
    body = (
        E("SET_VAR", 0x100, dest=code, src=E("LOAD", size=4, src=E("ADD", left=V(stack), right=C(0x18)))),
        E("SET_VAR", 0x104, dest=t0, src=V(code, 4)),
        E("SET_VAR", 0x104, dest=rest1, src=E("SUB", size=4, left=V(code, 4), right=C(0x9C402000, 4))),
        E("IF", 0x10A, condition=E("CMP_E", size=4, left=V(t0, 4), right=C(0x9C402000, 4))),
        E("SET_VAR", 0x10C, dest=t1, src=V(rest1, 4)),
        E("SET_VAR", 0x10C, dest=rest2, src=E("SUB", size=4, left=V(rest1, 4), right=C(0x10404, 4))),
        E("IF", 0x112, condition=E("CMP_E", size=4, left=V(t1, 4), right=C(0x10404, 4))),
        E("SET_VAR", 0x114, dest=t2, src=V(rest2, 4)),
        E("SET_VAR", 0x114, dest=rest3, src=E("SUB", size=4, left=V(rest2, 4), right=C(4, 4))),
        E("IF", 0x118, condition=E("CMP_E", size=4, left=V(t2, 4), right=C(4, 4))),
        E("SET_VAR", 0x11C, dest=cond, src=E("CMP_E", size=4, left=V(rest3, 4), right=C(0x138, 4))),
    )
    found = {(c.value, c.context) for c in collect_ioctl_candidates(ILFunction(0, "", (), body))}
    assert found == {
        (0x9C402000, "sub"), (0x9C402000, "cmp"), (0x9C412404, "sub"), (0x9C412404, "cmp"),
        (0x9C412408, "sub"), (0x9C412408, "cmp"), (0x9C412540, "cmp"),
    }
    assert is_plausible_ioctl(0x10404)  # the raw delta looks like a code by itself ...
    assert all(value != 0x10404 for value, _ in found)  # ... but is never reported


def test_deltas_reset_on_reassignment_and_calls():
    body = (
        E("SET_VAR", 0x10, dest=RCX, src=E("SUB", left=V(RAX), right=C(0x222000))),
        E("SET_VAR", 0x14, dest=RCX, src=E("LOAD", src=V(RDX))),                 # forget the delta
        E("IF", 0x18, condition=E("CMP_E", left=V(RCX), right=C(0x9C40E400))),
        E("SET_VAR", 0x1C, dest=RDX, src=E("SUB", left=V(RAX), right=C(0x222000))),
        E("CALL", 0x20, output=(RDX,), dest=P(0x5000), params=()),               # call clobbers rdx
        E("IF", 0x24, condition=E("CMP_E", left=V(RDX), right=C(0x9C40E404))),
        E("VAR_INIT", 0x28, dest=R8, src=E("ADD", left=C(-0x222000), right=V(RAX))),
        E("ASSIGN", 0x2C, dest=V(RBX), src=V(R8)),
        E("IF", 0x30, condition=E("CMP_E", left=V(RBX), right=C(8))),
    )
    found = {(c.value, c.address, c.context) for c in collect_ioctl_candidates(ILFunction(0, body=body))}
    assert (0x9C40E400, 0x18, "cmp") in found
    assert (0x9C40E404, 0x24, "cmp") in found
    assert (0x222008, 0x30, "cmp") in found
    assert (0x222000, 0x28, "sub") in found


def test_hlil_switch_on_a_delta():
    tree = E("SWITCH", 0x100, condition=E("SUB", size=4, left=V(RAX, 4), right=C(0x222000, 4)), cases=(
        E("CASE", 0x110, values=(C(0, 4),), body=E("NOP")),
        E("CASE", 0x120, values=(C(4, 4), C(0x10, 4)), body=E("NOP")),
        "junk",
        E("NOP"),
    ))
    found = [(c.value, c.address, c.context) for c in collect_ioctl_candidates(tree)]
    assert found == [(0x222000, 0x100, "sub"), (0x222000, 0x110, "case"), (0x222004, 0x120, "case"),
                     (0x222010, 0x120, "case")]


def test_sub_context_is_always_strict():
    tree = E("SUB", 0x10, size=4, left=V(RAX, 4), right=C(0xC0000022, 4))
    assert collect_ioctl_candidates(tree, strict=False) == ()
    assert collect_ioctl_candidates(E("SUB", 0x10, left=C(1), right=C(0x222000))) == ()
    assert collect_ioctl_candidates(E("SUB", 0x10, left=E("LOAD", src=V(RAX)), right=C(0x222000))) == ()


# ------------------------------------------------------------------------ handler facts


def test_analyze_handler_x64():
    iosl = reg("iosl", 40)
    body = (
        E("SET_VAR", 0x10, dest=RBX, src=V(ARG2)),
        E("SET_VAR", 0x14, dest=iosl, src=E("LOAD", src=E("ADD", left=V(RBX), right=C(0xB8)))),
        E("SET_VAR", 0x18, dest=RCX, src=E("LOAD", size=4, src=E("ADD", left=V(iosl), right=C(0x18)))),
        E("SET_VAR", 0x1C, dest=RDX, src=E("LOAD_STRUCT", src=V(iosl), offset=0x20)),
        E("SET_VAR", 0x20, dest=R8, src=E("LOAD_STRUCT", src=V(RBX), offset=0x70)),
        E("CALL", 0x24, output=(), dest=E("IMPORT", constant=0x9000, name="ntoskrnl!__imp_ProbeForRead"),
          params=(V(RDX),)),
        E("SET_VAR", 0x28, dest=RAX, src=E("LOAD", src=E("IMPORT", constant=0x9008, name="MmUserProbeAddress"))),
    )
    facts = analyze_handler(ILFunction(0x3000, "h", (ARG1, ARG2), body), 8)
    assert facts.reads_user_buffer and facts.reads_type3_input_buffer and facts.reads_io_control_code
    assert not facts.reads_system_buffer and not facts.reads_mdl_address
    assert facts.referenced_names == frozenset({"ProbeForRead", "MmUserProbeAddress"})


def test_analyze_handler_inline_stack_location_and_kills():
    body = (
        E("SET_VAR", 0x10, dest=RAX, src=E("LOAD", src=E("ADD", left=E("LOAD", src=E("ADD", left=V(ARG2), right=C(0xB8))),
                                                         right=C(0x20)))),
        E("SET_VAR", 0x14, dest=RCX, src=E("LOAD", src=E("ADD", left=V(ARG2), right=C(0x18)))),
        E("SET_VAR", 0x18, dest=RDX, src=E("LOAD", src=E("ADD", left=V(ARG2), right=C(0x08)))),
        E("SET_VAR", 0x1C, dest=ARG2, src=C(0)),                                   # Irp alias killed
        E("SET_VAR", 0x20, dest=R8, src=E("LOAD", src=E("ADD", left=V(ARG2), right=C(0x70)))),
        E("CALL", 0x24, output=(ARG1,), dest=P(0x5000, "_MmIsAddressValid@4"), params=()),
    )
    facts = analyze_handler(ILFunction(0, "", (ARG1, ARG2), body), 8)
    assert facts.reads_type3_input_buffer and facts.reads_system_buffer and facts.reads_mdl_address
    assert not facts.reads_user_buffer
    assert facts.referenced_names == frozenset({"MmIsAddressValid"})


def test_analyze_handler_x86_offsets_and_missing_param():
    irp = stack("arg_8", 8)
    eax = reg("eax", 50)
    body = (
        E("SET_VAR", 0x10, dest=eax, src=E("LOAD", src=E("ADD", left=V(irp, 4), right=C(0x60, 4)))),
        E("SET_VAR", 0x14, dest=RCX, src=E("LOAD", src=E("ADD", left=V(eax, 4), right=C(0x10, 4)))),
        E("SET_VAR", 0x18, dest=RDX, src=E("LOAD", src=E("ADD", left=V(irp, 4), right=C(0x3C, 4)))),
    )
    facts = analyze_handler(ILFunction(0, "", (stack("arg_4", 4), irp), body), 4)
    assert facts.reads_type3_input_buffer and facts.reads_user_buffer
    none = analyze_handler(ILFunction(0, "", (), body), 4)
    assert not (none.reads_user_buffer or none.reads_type3_input_buffer)


def test_handler_facts_merge_and_names():
    a = HandlerFacts(reads_user_buffer=True, referenced_names=frozenset({"A"}))
    b = HandlerFacts(reads_type3_input_buffer=True, referenced_names=frozenset({"B"}), functions_analyzed=2)
    merged = a.merge(b)
    assert merged.reads_user_buffer and merged.reads_type3_input_buffer
    assert merged.referenced_names == frozenset({"A", "B"}) and merged.functions_analyzed == 3
    named = a.with_names(["__imp_ProbeForWrite", "", 5])  # type: ignore[list-item]
    assert named.referenced_names == frozenset({"A", "ProbeForWrite"})


@pytest.mark.parametrize("raw,expected", [
    ("ProbeForRead", "ProbeForRead"),
    ("__imp_ProbeForRead", "ProbeForRead"),
    ("__imp__ProbeForRead@12", "ProbeForRead"),
    ("_imp__ProbeForRead", "ProbeForRead"),
    ("_ProbeForRead@12", "ProbeForRead"),
    ("@KfAcquireSpinLock@4", "KfAcquireSpinLock"),
    ("ntoskrnl.exe!MmMapIoSpace", "MmMapIoSpace"),
    ("NTOSKRNL!__imp_ZwTerminateProcess", "ZwTerminateProcess"),
    ("Namespace::Func", "Func"),
    ("  spaced  ", "spaced"),
    ("_except_handler4_common", "_except_handler4_common"),
    (None, ""),
    (42, ""),
])
def test_normalize_import_name(raw, expected):
    assert normalize_import_name(raw) == expected


def test_direct_callees():
    fn = ILFunction(0, "", (), (
        E("CALL", dest=P(0x3000), params=()),
        E("TAILCALL", dest=E("CONST", constant=0x2000), params=()),
        E("CALL", dest=E("IMPORT", constant=0x9000), params=()),
        E("CALL", dest=V(RAX), params=()),
        E("CALL", dest=P(-0x10), params=()),
        E("CALL", dest=P(0x3000), params=()),
        E("SET_VAR", dest=RAX, src=E("CALL", dest=P(0x4000), params=())),
    ))
    assert direct_callees(fn, 8) == (0x2000, 0x3000, 0x4000)
