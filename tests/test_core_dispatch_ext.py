"""DRIVER_OBJECT fill loops, derived aliases, global/FastIo stores and KMDF callback recovery depth."""

from __future__ import annotations

from driver_triage.core.analysis import (
    GlobalStore,
    resolve_wdf_callbacks,
    scan_driver_object_stores,
    scan_wdf_calls,
    wdf_request_dispatch_types,
)
from driver_triage.core.dispatch import (
    DriverObjectStore,
    build_dispatch_table,
    fast_io_device_control_offset,
    suggest_handler_name,
    wdf_params_layout,
)
from driver_triage.core.errors import ParseError
from driver_triage.core.il import ILExpr, ILFunction, ILVar
from driver_triage.core.wdf import wdf_functions_struct_definition, wdf_pfn_type_name, wdf_table_offset

import pytest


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
    return E("CONST_PTR", size=8, **fields)


def reg(name, storage):
    return ILVar(f"register:0:{storage}", name, "register", storage)


def stack(name, offset):
    return ILVar(f"stack:0:{offset}", name, "stack", offset)


ARG1, RAX, RCX, RDX, RDI, I = (reg(n, k) for k, n in enumerate(["arg1", "rax", "rcx", "rdx", "rdi", "i"], 1))
TABLE = 0x140005000
DISPATCH, DEVICE_CONTROL = 0x140001100, 0x140001200


def entry(*body):
    return ILFunction(0x1000, "DriverEntry", (ARG1, reg("arg2", 99)), tuple(body))


def test_indexed_fill_loop_then_explicit_override():
    scan = scan_driver_object_stores(entry(
        E("STORE", 0x10, dest=E("ADD", left=E("ADD", left=V(ARG1), right=E("LSL", left=E("ZX", src=V(I)), right=C(3))),
                                right=C(0x70)), src=P(DISPATCH)),
        E("STORE_STRUCT", 0x14, dest=V(ARG1), offset=0xE0, src=P(DEVICE_CONTROL)),
    ), 0, 8)
    assert scan.stores[0] == DriverObjectStore(0x70, DISPATCH, 0x10, fill=True)
    table = build_dispatch_table(scan.stores, 8)
    assert len(table.entries) == 28 and table.handler_for(14) == DEVICE_CONTROL and table.handler_for(27) == DISPATCH
    assert all(e.via_fill for e in table.entries if e.major != 14)
    assert table.overwritten == () and table.fill_handlers() == (DISPATCH,)


def test_scaled_index_variable_and_typed_member_array():
    scaled = reg("rcx_1", 50)
    scan = scan_driver_object_stores(entry(
        E("SET_VAR", 0x8, dest=scaled, src=E("MUL", left=V(I), right=C(8))),
        E("STORE", 0x10, dest=E("ADD", left=E("ADD", left=V(ARG1), right=C(0x70)), right=V(scaled)), src=P(DISPATCH)),
    ), 0, 8)
    assert scan.stores == (DriverObjectStore(0x70, DISPATCH, 0x10, fill=True),)
    wrong_scale = scan_driver_object_stores(entry(
        E("STORE", 0x10, dest=E("ADD", left=V(ARG1), right=E("MUL", left=V(I), right=C(4))), src=P(DISPATCH)),
    ), 0, 8)
    assert wrong_scale.stores == ()


def test_induction_pointer_fill_and_derived_aliases():
    body = (
        E("SET_VAR", 0x8, dest=RDI, src=E("ADD", left=V(ARG1), right=C(0x70))),     # rdi = &MajorFunction[0]
        E("SET_VAR", 0xC, dest=RAX, src=P(DISPATCH)),
        E("STORE", 0x10, dest=V(RDI), src=V(RAX)),                                    # *rdi = Dispatch
        E("SET_VAR", 0x14, dest=RDI, src=E("ADD", left=V(RDI), right=C(8))),          # rdi += 8  (loop)
        E("SET_VAR", 0x18, dest=RCX, src=E("ADD", left=V(ARG1), right=C(0x68))),
        E("STORE", 0x1C, dest=E("ADD", left=V(RCX), right=C(0x78)), src=P(DEVICE_CONTROL)),  # rcx+0x78 = 0xE0
    )
    scan = scan_driver_object_stores(entry(*body), 0, 8)
    assert scan.stores == (
        DriverObjectStore(0x70, DISPATCH, 0x10),
        DriverObjectStore(0x70, DISPATCH, 0x14, fill=True),
        DriverObjectStore(0xE0, DEVICE_CONTROL, 0x1C),
    )
    table = build_dispatch_table(scan.stores, 8)
    assert table.handler_for(0) == DISPATCH and table.handler_for(14) == DEVICE_CONTROL
    assert suggest_handler_name([m for m in range(28) if m != 14], via_fill=True) == "DispatchDefault"
    assert suggest_handler_name([0, 2, 3, 4]) == "DispatchShared"


def test_fill_after_explicit_store_overwrites_and_is_reported():
    table = build_dispatch_table([
        DriverObjectStore(0xE0, DEVICE_CONTROL, 0x10),
        DriverObjectStore(0x70, DISPATCH, 0x14, fill=True),
        DriverObjectStore(0x68, 0x140001300, 0x18),
        DriverObjectStore(0x70, DISPATCH, 0x1C, via_extension=True, fill=True),        # extension fills are ignored
    ], 8)
    assert table.handler_for(14) == DISPATCH
    assert table.overwritten == (DriverObjectStore(0xE0, DEVICE_CONTROL, 0x10),)


def test_global_and_fast_io_stores():
    pool = reg("pool", 60)
    body = (
        E("STORE", 0x10, dest=P(0x140007050), src=P(0x140002000)),                   # g_FastIo.FastIoDeviceControl
        E("SET_VAR", 0x14, dest=RDX, src=P(0x140007000)),
        E("STORE_STRUCT", 0x18, dest=V(RDX), offset=0x8, src=P(0x140002100)),
        E("STORE_STRUCT", 0x1C, dest=V(ARG1), offset=0x50, src=P(0x140007000)),       # FastIoDispatch = &g_FastIo
        E("CALL", 0x20, output=(pool,), dest=E("IMPORT", constant=0x9000, name="ExAllocatePool2"), params=()),
        E("STORE_STRUCT", 0x24, dest=V(ARG1), offset=0x50, src=V(pool)),               # FastIoDispatch = pool
        E("STORE_STRUCT", 0x28, dest=V(pool), offset=0x50, src=P(0x140002200)),
        E("STORE", 0x2C, dest=C(0x20), src=P(1)),                                       # tiny constant base: ignored
        E("STORE", 0x30, dest=E("ADD", left=E("LOAD", src=V(RCX)), right=V(I)), src=P(5)),  # unrelated
    )
    scan = scan_driver_object_stores(entry(*body), 0, 8)
    assert scan.global_stores == (GlobalStore(0x140007050, 0x140002000, 0x10), GlobalStore(0x140007008, 0x140002100, 0x18))
    assert scan.fast_io_fields == ((0x50, 0x140002200),)
    table = build_dispatch_table(scan.stores, 8)
    assert table.fast_io_dispatch == 0x140007000 and not table.is_empty
    assert fast_io_device_control_offset(8) == 0x50 and fast_io_device_control_offset(4) == 0x28
    with pytest.raises(ParseError):
        fast_io_device_control_offset(2)
    assert wdf_params_layout(8).type3_input_buffer == 0x20 and wdf_params_layout(4).io_control_code == 0x10
    with pytest.raises(ParseError):
        wdf_params_layout(6)


def _wdf_call(address, name, params):
    return E("CALL", address, output=(), dest=E("LOAD_STRUCT", src=V(RAX), offset=wdf_table_offset(name)),
             params=params)


def test_static_queue_config_memset_and_preprocess_callback():
    cfg = stack("config", -0x80)
    body = (
        E("SET_VAR", 0x10, dest=RAX, src=E("LOAD", src=P(TABLE))),
        # a queue config on the stack that is filled, then cleared by memset: no callback survives
        E("SET_VAR", 0x14, size=8, dest=stack("cb", -0x58), src=P(0x140003100)),     # cfg + 0x28
        E("CALL", 0x18, output=(), dest=E("IMPORT", constant=0x9000, name="memset"),
          params=(E("ADDRESS_OF", src=cfg), C(0), C(0x60))),
        _wdf_call(0x1C, "WdfIoQueueCreate", (C(0), C(0), E("ADDRESS_OF", src=cfg), C(0), C(0))),
        # a static queue config in .data, its EvtIoDeviceControl stored just before the call
        E("STORE", 0x20, dest=P(0x140008028), src=P(0x140003200)),
        _wdf_call(0x24, "WdfIoQueueCreate", (C(0), C(0), P(0x140008000), C(0), C(0))),
        # WdfDeviceInitAssignWdmIrpPreprocessCallback(Globals, DeviceInit, Evt, IRP_MJ_DEVICE_CONTROL, NULL, 0)
        E("SET_VAR", 0x28, dest=RDX, src=C(14)),
        _wdf_call(0x2C, "WdfDeviceInitAssignWdmIrpPreprocessCallback",
                  (C(0), C(0), P(0x140003300), V(RDX), C(0), C(0))),
        _wdf_call(0x30, "WdfDeviceInitAssignWdmIrpPreprocessCallback",
                  (C(0), C(0), P(0x140003400), C(99), C(0), C(0))),                 # invalid major -> None
        # an unnamed memset-like helper(&cfg, 0, n) also clears
        E("SET_VAR", 0x34, size=8, dest=stack("cb2", -0x58), src=P(0x140003500)),
        E("CALL", 0x38, output=(), dest=P(0x140009000), params=(E("ADDRESS_OF", src=cfg), C(0), C(0x60))),
        _wdf_call(0x3C, "WdfIoQueueCreate", (C(0), C(0), E("ADDRESS_OF", src=cfg), C(0), C(0))),
        _wdf_call(0x40, "WdfIoQueueCreate", (C(0), C(0), P(0x140008100), C(0), C(0))),  # static, read from the view
        E("SET_VAR", 0x44, dest=RCX, src=C(0x0E)),
        _wdf_call(0x48, "WdfDeviceConfigureRequestDispatching", (C(0), C(0), V(RCX))),
        _wdf_call(0x4C, "WdfDeviceConfigureRequestDispatching", (C(0), C(0), V(I))),
    )
    fn = ILFunction(0x2000, "EvtDriverDeviceAdd", (), body)
    calls = scan_wdf_calls(fn, TABLE, 8)
    memory = {0x140008128: 0x140003600, 0x140008110: 0x10}  # EvtIoDeviceControl and a too-small EvtIoDefault

    def read_pointer(address):
        if address == 0x140008118:
            raise RuntimeError("unreadable")
        return memory.get(address)

    hits = resolve_wdf_callbacks(fn, calls, 8, read_pointer)
    assert [(h.name, h.target, h.call_address, h.major) for h in hits] == [
        ("EvtIoDeviceControl", 0x140003200, 0x24, None),
        ("EvtDeviceWdmIrpPreprocess", 0x140003300, 0x2C, 14),
        ("EvtDeviceWdmIrpPreprocess", 0x140003400, 0x30, None),
        ("EvtIoDeviceControl", 0x140003600, 0x40, None),
    ]
    assert wdf_request_dispatch_types(fn, calls) == (0x0E,)
    assert wdf_request_dispatch_types(fn, ()) == ()


def test_wdf_struct_definition_member_types():
    text = wdf_functions_struct_definition(3, "WDFFUNCTIONS", {"WdfChildListCreate": "PFN_WDFCHILDLISTCREATE",
                                                               "WdfChildListGetDevice": "bad type!"})
    assert "    PFN_WDFCHILDLISTCREATE WdfChildListCreate;" in text
    assert "    void* WdfChildListGetDevice;" in text
    assert wdf_pfn_type_name("WdfDriverCreate") == "PFN_WDFDRIVERCREATE"
    with pytest.raises(ParseError):
        wdf_pfn_type_name("not valid")


def test_fast_io_table_on_the_stack():
    fio = stack("FastIo", -0x100)
    scan = scan_driver_object_stores(entry(
        E("SET_VAR_FIELD", 0x10, dest=fio, offset=0x50, src=P(0x140002300)),
        E("SET_VAR_FIELD", 0x14, dest=fio, offset=0x58, src=V(RCX)),            # unknown value: dropped
        E("SET_VAR", 0x18, dest=RDX, src=E("ADDRESS_OF", src=fio)),
        E("STORE_STRUCT", 0x1C, dest=V(ARG1), offset=0x50, src=V(RDX)),
    ), 0, 8)
    assert scan.fast_io_fields == ((0x50, 0x140002300),)
    direct = scan_driver_object_stores(entry(
        E("SET_VAR_FIELD", 0x10, dest=fio, offset=0x28, src=P(0x401000)),
        E("STORE_STRUCT", 0x1C, dest=V(ARG1), offset=0x28, src=E("ADDRESS_OF", src=fio)),
    ), 0, 4)
    assert direct.fast_io_fields == ((0x28, 0x401000),)
