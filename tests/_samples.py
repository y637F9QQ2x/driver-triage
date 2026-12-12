"""Shared builders for tests: a fully populated report and fake driver views.

The fake views model what Binary Ninja's MLIL/HLIL look like for small WDM and
KMDF drivers (x64 and x86), using the operand names of the real API.
"""

from __future__ import annotations

from typing import Dict

import binaryninja as bn

from driver_triage.core.analysis import HandlerFacts
from driver_triage.core.dispatch import DriverObjectStore, build_dispatch_table
from driver_triage.core.ioctl import decode_ioctl
from driver_triage.core.report import CallbackEntry, IoctlSite, TriageReport, WdfCallSite
from driver_triage.core.risk import HandlerInfo, assess_risk
from driver_triage.core.wdf import WdfBindInfo, WdfVersion, wdf_table_offset

M = bn.fake_mlil
H = bn.fake_hlil
REG = bn.VariableSourceType.RegisterVariableSourceType
STACK = bn.VariableSourceType.StackVariableSourceType


def sample_report(**overrides) -> TriageReport:
    dispatch = build_dispatch_table([
        DriverObjectStore(0x70, 0x140001100, 0x140001010),
        DriverObjectStore(0x80, 0x140001100, 0x140001014),
        DriverObjectStore(0xE0, 0x140001200, 0x140001018),
        DriverObjectStore(0x68, 0x140001300, 0x14000101C),
        DriverObjectStore(0x08, 0x140001500, 0x140001020, via_extension=True),
    ], 8)
    wdf = WdfBindInfo(WdfVersion(1, 15, 0), 444, 0x5000, 0x30, 8, 0x140003000, 0x140005000, 0, offset=0x40)
    facts = HandlerFacts(reads_type3_input_buffer=True, referenced_names=frozenset({"MmMapIoSpace"}),
                         functions_analyzed=2)
    handlers = (HandlerInfo(14, 0x140001200, "Dispatch|Device*Control", facts, "wdm"),)
    ioctls = (
        IoctlSite(0x222003, 0x140001230, 0x140001200, "case", "high"),
        IoctlSite(0x222003, 0x140001240, 0x140001200, "cmp", "high"),
        IoctlSite(0x9C40E400, 0x140001250, 0x140001200, "sub", "high"),
    )
    risk = assess_risk([decode_ioctl(0x222003), decode_ioctl(0x9C40E400)], {14: handlers[0]},
                       imports=["MmMapIoSpace"])
    values = dict(
        driver_model="KMDF", pointer_size=8, image_base=0x140000000, view_name="sample<b>.sys",
        entry_points=(0x140001000,), dispatch=dispatch, wdf=wdf, wdf_bind_info_address=0x140004040,
        callbacks=(CallbackEntry("EvtIoDeviceControl", 0x140006000, "WdfIoQueueCreate", 0x140002040),),
        wdf_calls=(WdfCallSite(0x140002040, 152, "WdfIoQueueCreate", 0x140002000),
                   WdfCallSite(0x140002050, 75, "WdfDeviceCreate", 0x140002000)),
        ioctls=ioctls, handlers=handlers, risk=risk, notes=("note [one](x)", "second"),
    )
    values.update(overrides)
    return TriageReport(**values)


# ------------------------------------------------------------------------ IL helpers


def var(name: str, storage: int, source=REG, index: int = 0) -> bn.Variable:
    return bn.Variable(name, source, index, storage)


def v(variable, size: int = 8):
    # MediumLevelILVar.detailed_operands names its operand "var"
    return M("VAR", size=size, var=variable)


def c(value: int, size: int = 8):
    return M("CONST", size=size, constant=value)


def p(value: int):
    return M("CONST_PTR", size=8, constant=value)


def add(left, right, size: int = 8):
    return M("ADD", size=size, left=left, right=right)


def load(src, size: int = 8):
    return M("LOAD", size=size, src=src)


def load_struct(src, offset: int, size: int = 8):
    return M("LOAD_STRUCT", size=size, src=src, offset=offset)


def call(address: int, dest, params=(), output=()):
    return M("CALL", address, output=list(output), dest=dest, params=list(params))


# ---------------------------------------------------------------------- WDM (x64)

BASE64 = 0x140000000
WDM = {
    "GsDriverEntry": BASE64 + 0x1000,
    "DriverEntry": BASE64 + 0x1100,
    "SetupPnp": BASE64 + 0x1200,
    "Unload": BASE64 + 0x1300,
    "CreateClose": BASE64 + 0x1400,
    "DeviceControl": BASE64 + 0x1500,
    "Pnp": BASE64 + 0x1600,
    "Helper": BASE64 + 0x1700,
    "IAT_IofCompleteRequest": BASE64 + 0x4000,
    "IAT_MmMapIoSpace": BASE64 + 0x4008,
}


def build_wdm_x64_view() -> bn.BinaryView:
    bv = bn.BinaryView(bytes(0x8000), BASE64, filename="C:\\drivers\\vuln.sys")
    bv.fake_add_section(".text", BASE64 + 0x1000, 0x3000, bn.SectionSemantics.ReadOnlyCodeSectionSemantics)
    bv.fake_add_section(".rdata", BASE64 + 0x4000, 0x1000, bn.SectionSemantics.ReadOnlyDataSectionSemantics)
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, WDM["IAT_IofCompleteRequest"], "IofCompleteRequest")
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, WDM["IAT_MmMapIoSpace"], "MmMapIoSpace")
    bv.fake_add_symbol(bn.SymbolType.ImportedFunctionSymbol, BASE64 + 0x9000, "IoCreateDevice")

    arg1, arg2 = var("arg1", 1), var("arg2", 2)
    rax, rcx, rdx, iosl = var("rax", 3), var("rcx", 4), var("rdx", 5), var("rax_1", 6)

    gs = bv.fake_add_function(WDM["GsDriverEntry"], "GsDriverEntry", auto_named=False, params=[arg1, arg2], mlil=[
        M("TAILCALL", WDM["GsDriverEntry"] + 0x10, output=[], dest=p(WDM["DriverEntry"]),
          params=[v(arg1), v(arg2)]),
    ])
    bv.entry_function = gs
    base = WDM["DriverEntry"]
    bv.fake_add_function(base, "DriverEntry", auto_named=False, params=[arg1, arg2], mlil=[
        M("SET_VAR", base + 0x04, dest=rax, src=p(WDM["CreateClose"])),
        M("STORE", base + 0x08, size=8, dest=add(v(arg1), c(0x70)), src=v(rax)),
        M("STORE", base + 0x0C, size=8, dest=add(v(arg1), c(0x80)), src=v(rax)),
        M("STORE_STRUCT", base + 0x10, size=8, dest=v(arg1), offset=0xE0, src=p(WDM["DeviceControl"])),
        M("STORE_STRUCT", base + 0x14, size=8, dest=v(arg1), offset=0x68, src=p(WDM["Unload"])),
        call(base + 0x18, p(WDM["SetupPnp"]), [v(arg1)]),
        M("RET", base + 0x1C, src=[c(0, 4)]),
    ])
    bv.fake_add_function(WDM["SetupPnp"], params=[arg1], mlil=[
        M("STORE_STRUCT", WDM["SetupPnp"] + 4, size=8, dest=v(arg1), offset=0x148, src=p(WDM["Pnp"])),
    ])
    bv.fake_add_function(WDM["Unload"], params=[arg1], mlil=[M("RET", WDM["Unload"], src=[])])
    bv.fake_add_function(WDM["CreateClose"], "MyCreateClose", auto_named=False, params=[arg1, arg2], mlil=[])
    bv.fake_add_function(WDM["Pnp"], params=[arg1, arg2], mlil=[])
    dc = WDM["DeviceControl"]
    hlil_root = H("BLOCK", dc, body=[
        # uint32_t rcx = *(*(arg2 + 0xb8) + 0x18)   (IoStackLocation->Parameters.DeviceIoControl.IoControlCode)
        H("VAR_INIT", dc + 0x08, dest=rcx, src=H("DEREF", size=4, src=H(
            "ADD", left=H("DEREF", size=8, src=H("ADD", left=H("VAR", var=arg2), right=H("CONST", constant=0xB8))),
            right=H("CONST", constant=0x18)))),
        H("SWITCH", dc + 0x30, condition=H("VAR", size=4, var=rcx), default=H("NOP"), cases=[
            H("CASE", dc + 0x40, values=[H("CONST", size=4, constant=0x222003)], body=H("NOP")),
            H("CASE", dc + 0x50, values=[H("CONST", size=4, constant=0x22200B)], body=H("NOP")),
        ]),
    ])
    bv.fake_add_function(dc, params=[arg1, arg2], hlil=hlil_root, mlil=[
        M("SET_VAR", dc + 0x04, dest=iosl, src=load(add(v(arg2), c(0xB8)))),
        M("SET_VAR", dc + 0x08, dest=rcx, src=load(add(v(iosl), c(0x18)), 4)),
        M("SET_VAR", dc + 0x0C, dest=rdx, src=load(add(v(iosl), c(0x20)))),
        M("IF", dc + 0x20, condition=M("CMP_E", size=4, left=v(rcx, 4), right=c(0x222003, 4)), true=1, false=2),
        M("IF", dc + 0x28, condition=M("CMP_E", size=4, left=v(rcx, 4), right=c(0x9C40E400, 4)), true=3, false=4),
        call(dc + 0x60, p(WDM["Helper"]), [v(rdx), v(rcx, 4)]),
        call(dc + 0x64, M("IMPORT", constant=WDM["IAT_IofCompleteRequest"]), [v(arg2), c(0)]),
        M("RET", dc + 0x68, src=[c(0, 4)]),
    ])
    helper = WDM["Helper"]
    bv.fake_add_function(helper, params=[arg1, rcx], mlil=[
        M("IF", helper + 0x10, condition=M("CMP_E", size=4, left=v(rcx, 4), right=c(0x222007, 4)), true=1, false=2),
        call(helper + 0x14, M("IMPORT", constant=WDM["IAT_MmMapIoSpace"]), [c(0), c(0x1000), c(0)]),
    ])
    return bv


# ---------------------------------------------------------------------- WDM (x86)

BASE32 = 0x10000
WDM32 = {"DriverEntry": BASE32 + 0x1000, "Create": BASE32 + 0x1100, "DeviceControl": BASE32 + 0x1200,
         "Unload": BASE32 + 0x1300, "IAT_ProbeForRead": BASE32 + 0x3000}


def build_wdm_x86_view() -> bn.BinaryView:
    bv = bn.BinaryView(bytes(0x4000), BASE32, arch=bn.Architecture("x86", 4), filename="build/x86/x86.sys",
                       platform="windows-x86")
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, WDM32["IAT_ProbeForRead"], "_ProbeForRead@12")
    arg_4 = var("arg_4", 4, STACK)
    arg_8 = var("arg_8", 8, STACK)
    eax, ecx, edx = var("eax", 11), var("ecx", 12), var("edx", 13)
    de = WDM32["DriverEntry"]
    entry = bv.fake_add_function(de, params=[arg_4, arg_8], mlil=[
        M("SET_VAR", de + 1, dest=eax, src=v(arg_4, 4)),
        M("STORE", de + 2, size=4, dest=add(v(eax, 4), c(0x38, 4), 4), src=M("CONST_PTR", size=4, constant=WDM32["Create"])),
        M("STORE", de + 3, size=4, dest=add(v(eax, 4), c(0x70, 4), 4),
          src=M("CONST_PTR", size=4, constant=WDM32["DeviceControl"])),
        M("STORE", de + 4, size=4, dest=add(v(eax, 4), c(0x34, 4), 4), src=M("CONST_PTR", size=4, constant=WDM32["Unload"])),
    ])
    bv.entry_function = entry
    bv.fake_add_function(WDM32["Create"], params=[arg_4, arg_8], mlil=[])
    bv.fake_add_function(WDM32["Unload"], params=[arg_4], mlil=[])
    dc = WDM32["DeviceControl"]
    bv.fake_add_function(dc, params=[arg_4, arg_8], mlil=[
        M("SET_VAR", dc + 1, dest=eax, src=load(add(v(arg_8, 4), c(0x60, 4), 4), 4)),
        M("SET_VAR", dc + 2, dest=ecx, src=load(add(v(eax, 4), c(0x10, 4), 4), 4)),
        M("SET_VAR", dc + 3, dest=edx, src=load(add(v(eax, 4), c(0x0C, 4), 4), 4)),
        call(dc + 4, M("IMPORT", size=4, constant=WDM32["IAT_ProbeForRead"]), [v(ecx, 4), c(16, 4), c(1, 4)]),
        M("IF", dc + 5, condition=M("CMP_E", size=4, left=v(edx, 4), right=c(0x222003, 4)), true=1, false=2),
    ])
    return bv


# ---------------------------------------------------------------------- KMDF (x64)

KMDF = {
    "FxDriverEntry": BASE64 + 0x1000,
    "FxStubDriverUnload": BASE64 + 0x1050,
    "DriverEntry": BASE64 + 0x1100,
    "EvtDriverDeviceAdd": BASE64 + 0x2000,
    "EvtIoDeviceControl": BASE64 + 0x3000,
    "IAT_WdfVersionBind": BASE64 + 0x4000,
    "GuardFptr": BASE64 + 0x4200,
    "Component": BASE64 + 0x4100,
    "BindInfo": BASE64 + 0x5040,
    "WdfFunctions": BASE64 + 0x5100,
}


def _bind_info_bytes() -> bytes:
    data = bytearray(0x30)
    data[0:4] = (0x30).to_bytes(4, "little")
    data[8:16] = KMDF["Component"].to_bytes(8, "little")
    data[0x10:0x14] = (1).to_bytes(4, "little")
    data[0x14:0x18] = (15).to_bytes(4, "little")
    data[0x1C:0x20] = (444).to_bytes(4, "little")
    data[0x20:0x28] = KMDF["WdfFunctions"].to_bytes(8, "little")
    return bytes(data)


def build_kmdf_x64_view() -> bn.BinaryView:
    bv = bn.BinaryView(bytes(0x8000), BASE64, filename="kmdf.sys")
    bv.fake_add_section(".text", BASE64 + 0x1000, 0x3000, bn.SectionSemantics.ReadOnlyCodeSectionSemantics)
    bv.fake_add_section(".rdata", BASE64 + 0x4000, 0x1000, bn.SectionSemantics.ReadOnlyDataSectionSemantics)
    bv.fake_add_section(".data", BASE64 + 0x5000, 0x1000, bn.SectionSemantics.ReadWriteDataSectionSemantics)
    bv.write(KMDF["Component"], "KmdfLibrary\0".encode("utf-16-le"))
    bv.write(KMDF["BindInfo"], _bind_info_bytes())
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, KMDF["IAT_WdfVersionBind"], "WdfVersionBind")
    bv.fake_add_symbol(bn.SymbolType.DataSymbol, KMDF["GuardFptr"], "__guard_dispatch_icall_fptr")
    bv.fake_add_symbol(bn.SymbolType.DataSymbol, KMDF["WdfFunctions"], "data_140005100")

    arg1, arg2, arg5 = var("arg1", 1), var("arg2", 2), var("arg5", 7)
    rax, rcx, globals_var = var("rax", 3), var("rcx", 4), var("WdfDriverGlobals", 20)
    var_28 = var("var_28", -0x28, STACK)
    var_c8 = var("var_c8", -0xC8, STACK)
    var_a0 = var("var_a0", -0xA0, STACK)
    table = KMDF["WdfFunctions"]

    fx = KMDF["FxDriverEntry"]
    entry = bv.fake_add_function(fx, "FxDriverEntry", auto_named=False, size=0x50, params=[arg1, arg2], mlil=[
        call(fx + 0x10, p(KMDF["DriverEntry"]), [v(arg1), v(arg2)]),
        M("STORE_STRUCT", fx + 0x20, size=8, dest=v(arg1), offset=0x68, src=p(KMDF["FxStubDriverUnload"])),
    ])
    bv.entry_function = entry
    bv.fake_add_function(KMDF["FxStubDriverUnload"], size=0x20, params=[arg1], mlil=[])
    de = KMDF["DriverEntry"]
    driver_entry = bv.fake_add_function(de, "DriverEntry", auto_named=False, params=[arg1, arg2], mlil=[
        M("SET_VAR", de + 0x04, dest=rax, src=load(p(table))),
        M("SET_VAR", de + 0x08, size=4, dest=var_28, src=c(0x20, 4)),
        M("SET_VAR_FIELD", de + 0x0C, size=8, dest=var_28, offset=8, src=p(KMDF["EvtDriverDeviceAdd"])),
        call(de + 0x10, load_struct(v(rax), wdf_table_offset("WdfDriverCreate")),
             [v(globals_var), v(arg1), v(arg2), c(0), M("ADDRESS_OF", src=var_28), c(0)]),
    ])
    ada = KMDF["EvtDriverDeviceAdd"]
    add_device = bv.fake_add_function(ada, params=[arg1, arg2], mlil=[
        M("SET_VAR", ada + 0x04, dest=rax, src=load(p(table))),
        call(ada + 0x08, load_struct(v(rax), wdf_table_offset("WdfDeviceInitAssignName")), [v(globals_var), v(arg2), c(0)]),
        call(ada + 0x0C, load_struct(v(rax), wdf_table_offset("WdfDeviceCreate")), [v(globals_var), v(arg2), c(0), c(0)]),
        M("SET_VAR", ada + 0x10, size=4, dest=var_c8, src=c(0x60, 4)),
        M("SET_VAR", ada + 0x14, size=8, dest=var_a0, src=p(KMDF["EvtIoDeviceControl"])),
        call(ada + 0x18, load_struct(v(rax), wdf_table_offset("WdfIoQueueCreate")),
             [v(globals_var), c(0), M("ADDRESS_OF", src=var_c8), c(0), c(0)]),
    ])
    io = KMDF["EvtIoDeviceControl"]
    hlil_root = H("BLOCK", io, body=[
        H("SWITCH", io + 0x10, condition=H("VAR", size=4, var=arg5), default=H("NOP"), cases=[
            H("CASE", io + 0x20, values=[H("CONST", size=4, constant=0x222003)], body=H("NOP")),
            H("CASE", io + 0x30, values=[H("CONST", size=4, constant=0x222000)], body=H("NOP")),
        ]),
    ])
    io_func = bv.fake_add_function(io, params=[arg1, arg2, var("arg3", 8), var("arg4", 9), arg5], hlil=hlil_root, mlil=[
        M("SET_VAR", io + 0x38, dest=rax, src=load(p(table))),
        call(io + 0x40, load_struct(v(rax), wdf_table_offset("WdfRequestRetrieveUnsafeUserInputBuffer")),
             [v(globals_var), v(arg2), c(0), c(0), c(0)]),
        M("SET_VAR", io + 0x44, dest=rcx, src=load_struct(v(rax), wdf_table_offset("WdfRequestGetParameters"))),
        call(io + 0x48, load(p(KMDF["GuardFptr"])), [v(globals_var), v(arg2), c(0)]),
        call(io + 0x50, load_struct(v(rax), wdf_table_offset("WdfRequestComplete")), [v(globals_var), v(arg2), c(0)]),
    ])
    for func, address in ((driver_entry, de + 0x04), (add_device, ada + 0x04), (io_func, io + 0x38)):
        bv.fake_add_code_ref(table, func, address)
    return bv


def expected_names() -> Dict[str, int]:
    return dict(WDM)
