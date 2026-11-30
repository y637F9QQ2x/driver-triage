"""bn_adapter: new recovery paths, exposure, annotations lifecycle, tags, prototypes and enum displays."""

from __future__ import annotations

import binaryninja as bn
from _samples import (
    BASE64,
    KMDF,
    WDM,
    M,
    add,
    build_kmdf_x64_view,
    build_wdm_x64_view,
    c,
    call,
    load,
    load_struct,
    p,
    v,
    var,
)

from driver_triage import bn_adapter
from driver_triage.bn_adapter import (
    ANNOTATIONS_KEY,
    ENUM_NAME,
    TAG_TYPE,
    TAG_TYPE_RISK,
    ILConverter,
    analyze_view,
    apply_report,
    comment_constants_at,
    decode_constants_with_confidence,
    remove_annotations,
    run_analysis,
    wait_for_analysis,
)
from driver_triage.core.options import AnalysisOptions
from driver_triage.core.report import IoctlSite, TriageReport
from driver_triage.core.wdf import wdf_table_offset

STACK = bn.VariableSourceType.StackVariableSourceType
ARG1, ARG2 = var("arg1", 1), var("arg2", 2)
RAX, RCX, RDX, R8 = var("rax", 3), var("rcx", 4), var("rdx", 5), var("r8", 6)


def _wide(text):
    return (text + "\0").encode("utf-16-le")


def _pe_header(subsystem=1, machine=0x8664, exception=(0, 0)):
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\0\0"
    data[0x84:0x86] = machine.to_bytes(2, "little")
    data[0x94:0x96] = (0xF0).to_bytes(2, "little")
    data[0x98:0x9A] = (0x20B).to_bytes(2, "little")
    data[0x98 + 56:0x98 + 60] = (0x9000).to_bytes(4, "little")
    data[0x98 + 68:0x98 + 70] = subsystem.to_bytes(2, "little")
    data[0x98 + 108:0x98 + 112] = (16).to_bytes(4, "little")
    data[0x98 + 112 + 24:0x98 + 112 + 28] = exception[0].to_bytes(4, "little")
    data[0x98 + 112 + 28:0x98 + 112 + 32] = exception[1].to_bytes(4, "little")
    return bytes(data)


# --------------------------------------------------------------------- converter


def test_converter_intrinsics_and_if_branch_addresses():
    bv = build_wdm_x64_view()

    class Intrinsic:
        arch = bv.arch
        index = 7
        name = "__wrmsr"

    func = bv.fake_add_function(0x140007000, mlil=[
        M("IF", 0x140007000, condition=M("CMP_E", left=c(1), right=c(2)), true=1, false=2),
        M("INTRINSIC", 0x140007004, output=[], intrinsic=Intrinsic(), params=[c(0x174)]),
        M("RET", 0x140007008, src=[]),
    ])
    ir = ILConverter(bv).mlil_function(func)
    branch = ir.body[0]
    assert branch.get("true_address") == 0x140007004 and branch.get("false_address") == 0x140007008
    assert ir.body[1].get("intrinsic") == "__wrmsr"
    out_of_range = ILConverter(bv).expr(M("IF", condition=c(1), true=99, false=-1))
    assert out_of_range.get("true_address") is None and out_of_range.get("false_address") is None


# ------------------------------------------------------------------------- KMDF


def build_kmdf_in_caller_view(probe=False):
    bv = build_kmdf_x64_view()
    in_caller = BASE64 + 0x3800
    table = KMDF["WdfFunctions"]
    add_device = bv.get_function_at(KMDF["EvtDriverDeviceAdd"])
    add_device._mlil._instructions.append(
        call(KMDF["EvtDriverDeviceAdd"] + 0x1C,
             load_struct(v(RAX), wdf_table_offset("WdfDeviceInitSetIoInCallerContextCallback")),
             [v(var("WdfDriverGlobals", 20)), v(ARG2), p(in_caller)]))
    request = var("Request", 30)
    buffer = var("buffer", -0x20, STACK)
    body = [
        M("SET_VAR", in_caller + 0x04, dest=RAX, src=load(p(table))),
        call(in_caller + 0x08, load_struct(v(RAX), wdf_table_offset("WdfRequestRetrieveUnsafeUserInputBuffer")),
             [v(var("WdfDriverGlobals", 20)), v(request), c(0), M("ADDRESS_OF", src=buffer), c(0)]),
        M("SET_VAR", in_caller + 0x0C, dest=RCX, src=load(v(buffer))),
        call(in_caller + 0x10, load_struct(v(RAX), wdf_table_offset("WdfRequestWdmGetIrp")),
             [v(var("WdfDriverGlobals", 20)), v(request)], output=[RDX]),
        M("SET_VAR", in_caller + 0x14, dest=R8, src=load(add(v(RDX), c(0x70)))),
    ]
    if probe:
        body.append(call(in_caller + 0x18,
                         load_struct(v(RAX), wdf_table_offset("WdfRequestProbeAndLockUserBufferForRead")),
                         [v(var("WdfDriverGlobals", 20)), v(request), v(RCX), c(8), c(0)]))
    func = bv.fake_add_function(in_caller, params=[var("Device", 31), request], mlil=body)
    bv.fake_add_code_ref(table, func, in_caller + 0x04)
    # the queue callback no longer touches raw buffers
    io = bv.get_function_at(KMDF["EvtIoDeviceControl"])
    io._mlil._instructions = [i for i in io._mlil._instructions if i.address != KMDF["EvtIoDeviceControl"] + 0x40]
    return bv, in_caller


def test_kmdf_in_caller_context_is_analysed_as_an_ioctl_handler():
    bv, in_caller = build_kmdf_in_caller_view()
    report = analyze_view(bv)
    assert any(cb.name == "EvtIoInCallerContext" and cb.target == in_caller for cb in report.callbacks)
    # every callback is its own handler row, so findings point at the routine that shows the problem
    kmdf = {h.address: h for h in report.handlers if h.framework == "kmdf" and h.major == 14}
    assert set(kmdf) == {KMDF["EvtIoDeviceControl"], in_caller}
    handler = kmdf[in_caller]
    assert handler.name == f"sub_{in_caller:x} (EvtIoInCallerContext)"
    assert "WdfRequestRetrieveUnsafeUserInputBuffer" in handler.facts.referenced_names
    assert handler.facts.reads_user_buffer  # through the IRP returned by WdfRequestWdmGetIrp
    assert "WdfRequestRetrieveUnsafeUserInputBuffer" not in kmdf[KMDF["EvtIoDeviceControl"]].facts.referenced_names
    critical = [f for f in report.risk.by_category("unvalidated_user_buffer") if f.severity == "critical"]
    assert len(critical) == 2 and {f.address for f in critical} == {in_caller}
    assert all(handler.name in f.title for f in critical)
    probed, _ = build_kmdf_in_caller_view(probe=True)
    report = analyze_view(probed)
    titles = {f.title for f in report.risk.by_category("unvalidated_user_buffer")}
    assert not any("METHOD_NEITHER buffer" in t for t in titles)
    names = apply_report(bv, analyze_view(bv)).renamed
    assert (in_caller, "EvtIoInCallerContext") in names


def test_kmdf_wdm_preprocess_and_dispatching_routes_default_queue():
    bv = build_kmdf_x64_view()
    preprocess, default = BASE64 + 0x3900, BASE64 + 0x3A00
    add_device = bv.get_function_at(KMDF["EvtDriverDeviceAdd"])
    add_device._mlil._instructions.extend([
        call(KMDF["EvtDriverDeviceAdd"] + 0x20,
             load_struct(v(RAX), wdf_table_offset("WdfDeviceInitAssignWdmIrpPreprocessCallback")),
             [v(var("WdfDriverGlobals", 20)), v(ARG2), p(preprocess), c(14), c(0), c(0)]),
        call(KMDF["EvtDriverDeviceAdd"] + 0x24, load_struct(v(RAX), wdf_table_offset("WdfIoQueueCreate")),
             [v(var("WdfDriverGlobals", 20)), c(0), p(BASE64 + 0x5200), c(0), c(0)]),
        call(KMDF["EvtDriverDeviceAdd"] + 0x28, load_struct(v(RAX), wdf_table_offset("WdfDeviceConfigureRequestDispatching")),
             [v(var("WdfDriverGlobals", 20)), c(0), c(0x0E)]),
    ])
    bv.write(BASE64 + 0x5200 + 0x10, default.to_bytes(8, "little"))  # static WDF_IO_QUEUE_CONFIG.EvtIoDefault
    bv.fake_add_function(preprocess, params=[var("Device", 40), ARG2], mlil=[
        M("SET_VAR", preprocess + 4, dest=RAX, src=load(add(v(ARG2), c(0x70)))),
    ])
    bv.fake_add_function(default, params=[var("Queue", 41), var("Request", 42)], mlil=[])
    report = analyze_view(bv)
    assert any(cb.name == "EvtDeviceWdmIrpPreprocess" and cb.major == 14 for cb in report.callbacks)
    assert any(cb.name == "EvtIoDefault" and cb.target == default for cb in report.callbacks)
    wdm = [h for h in report.handlers if h.framework == "wdm"]
    assert wdm and wdm[0].address == preprocess and wdm[0].facts.reads_user_buffer
    kmdf = {h.address: h.name for h in report.handlers if h.framework == "kmdf" and h.major == 14}
    assert set(kmdf) == {KMDF["EvtIoDeviceControl"], default} and kmdf[default].endswith("(EvtIoDefault)")
    assert any("WdfRequestTypeDeviceControl" in note for note in report.notes)


# ----------------------------------------------------------------------- fast I/O


def build_fastio_view(static=False, via_pool=False):
    bv = build_wdm_x64_view()
    fast_table, fast_dc = BASE64 + 0x6000, BASE64 + 0x1900
    entry = bv.get_function_at(WDM["DriverEntry"])
    stores = [M("STORE_STRUCT", WDM["DriverEntry"] + 0x30, size=8, dest=v(ARG1), offset=0x50, src=p(fast_table))]
    if not static and not via_pool:
        stores.insert(0, M("STORE", WDM["DriverEntry"] + 0x2C, size=8, dest=p(fast_table + 0x50), src=p(fast_dc)))
    if via_pool:
        pool = var("pool", 50)
        stores = [
            call(WDM["DriverEntry"] + 0x28, M("IMPORT", constant=BASE64 + 0x9100), [c(0x100)], output=[pool]),
            M("STORE_STRUCT", WDM["DriverEntry"] + 0x2C, size=8, dest=v(ARG1), offset=0x50, src=v(pool)),
            M("STORE_STRUCT", WDM["DriverEntry"] + 0x30, size=8, dest=v(pool), offset=0x50, src=p(fast_dc)),
        ]
    entry._mlil._instructions[-1:-1] = stores
    if static:
        bv.write(fast_table + 0x50, fast_dc.to_bytes(8, "little"))
    params = [var(n, 60 + i) for i, n in enumerate(["FileObject", "Wait", "InputBuffer", "InputBufferLength",
                                                    "OutputBuffer", "OutputBufferLength", "IoControlCode", "IoStatus",
                                                    "DeviceObject"])]
    bv.fake_add_function(fast_dc, params=params, mlil=[
        M("IF", fast_dc + 4, condition=M("CMP_E", size=4, left=v(params[6], 4), right=c(0x222000, 4)), true=1, false=2),
        M("SET_VAR", fast_dc + 8, dest=RAX, src=load(v(params[2]))),
    ])
    return bv, fast_dc


def test_fast_io_device_control_from_stores_static_table_and_pool():
    for kwargs in ({}, {"static": True}, {"via_pool": True}):
        bv, fast_dc = build_fastio_view(**kwargs)
        report = analyze_view(bv)
        assert report.dispatch.fast_io_device_control == fast_dc, kwargs
        fast = [h for h in report.handlers if h.framework == "fastio"]
        assert fast and fast[0].facts.unprobed_sources == frozenset({"fastio_input"})
        assert any(s.code == 0x222000 and s.function == fast_dc for s in report.ioctls)
        critical = [f for f in report.risk.by_category("unvalidated_user_buffer") if "fast I/O" in f.title]
        assert critical and "0x00222000" in critical[0].detail
    result = apply_report(bv, report)
    assert (fast_dc, "FastIoDeviceControl") in result.renamed
    assert bv.get_function_at(fast_dc).user_type.text.startswith("uint8_t FastIoDeviceControl(void* FileObject")


def test_fast_io_dispatch_without_device_control_adds_a_note():
    bv = build_wdm_x64_view()
    entry = bv.get_function_at(WDM["DriverEntry"])
    entry._mlil._instructions.insert(0, M("STORE_STRUCT", WDM["DriverEntry"], size=8, dest=v(ARG1), offset=0x50,
                                          src=p(BASE64 + 0x6000)))
    report = analyze_view(bv)
    assert report.dispatch.fast_io_device_control is None
    assert any("FastIoDeviceControl member could not be resolved" in note for note in report.notes)


# ------------------------------------------------------------------ dispatch loops


def test_fill_loop_dispatch_and_dispatch_default_name():
    bv = build_wdm_x64_view()
    entry = bv.get_function_at(WDM["DriverEntry"])
    i = var("i", 70)
    entry._mlil._instructions.insert(0, M("STORE", WDM["DriverEntry"] + 1, size=8,
                                          dest=add(add(v(ARG1), M("LSL", left=v(i), right=c(3))), c(0x70)),
                                          src=p(WDM["Pnp"])))
    report = analyze_view(bv)
    assert len(report.dispatch.entries) == 28
    assert report.dispatch.handler_for(14) == WDM["DeviceControl"]
    assert report.dispatch.handler_for(5) == WDM["Pnp"]
    renamed = dict(apply_report(bv, report).renamed)
    assert renamed[WDM["Pnp"]] == "DispatchDefault"


# --------------------------------------------------------------------- exposure


def build_exposed_view(sddl=None):
    bv = build_wdm_x64_view()
    name_va, link_va, sddl_va = BASE64 + 0x4100, BASE64 + 0x4200, BASE64 + 0x4300
    bv.write(name_va, _wide("\\Device\\Vuln"))
    bv.write(link_va, _wide("\\DosDevices\\Vuln"))
    us_name = var("DeviceName", -0x40, STACK)
    us_link = var("LinkName", -0x30, STACK)
    entry = bv.get_function_at(WDM["DriverEntry"])
    body = [
        call(WDM["DriverEntry"] + 0x40, M("IMPORT", constant=BASE64 + 0x9010, name="RtlInitUnicodeString"),
             [M("ADDRESS_OF", src=us_name), p(name_va)]),
        call(WDM["DriverEntry"] + 0x44, M("IMPORT", constant=BASE64 + 0x9000, name="IoCreateDevice"),
             [v(ARG1), c(0), M("ADDRESS_OF", src=us_name), c(0x22), c(0), c(0), c(0)]),
        call(WDM["DriverEntry"] + 0x48, M("IMPORT", constant=BASE64 + 0x9010, name="RtlInitUnicodeString"),
             [M("ADDRESS_OF", src=us_link), p(link_va)]),
        call(WDM["DriverEntry"] + 0x4C, M("IMPORT", constant=BASE64 + 0x9018, name="IoCreateSymbolicLink"),
             [M("ADDRESS_OF", src=us_link), M("ADDRESS_OF", src=us_name)]),
    ]
    if sddl is not None:
        text = _wide(sddl)
        bv.write(sddl_va, len(text[:-2]).to_bytes(2, "little") + len(text).to_bytes(2, "little") + bytes(4)
                 + (sddl_va + 0x10).to_bytes(8, "little"))
        bv.write(sddl_va + 0x10, text)
        body[1] = call(WDM["DriverEntry"] + 0x44, M("IMPORT", constant=BASE64 + 0x9020, name="IoCreateDeviceSecure"),
                       [v(ARG1), c(0), M("ADDRESS_OF", src=us_name), c(0x22), c(0x100), c(0), p(sddl_va), c(0), c(0)])
    entry._mlil._instructions[-1:-1] = body
    return bv


def test_device_exposure_default_security_escalates_file_any_access():
    report = analyze_view(build_exposed_view())
    exposure = report.exposure
    assert exposure.level == "world" and exposure.devices == ("\\Device\\Vuln",)
    assert exposure.user_paths == ("\\\\.\\Vuln",) and exposure.missing_secure_open == ("\\Device\\Vuln",)
    assert {f.ioctl: f.severity for f in report.risk.by_category("file_any_access")}[0x222003] == "high"
    assert report.risk.by_category("missing_secure_open")
    restricted = analyze_view(build_exposed_view("D:P(A;;GA;;;SY)(A;;GA;;;BA)")).exposure
    assert restricted.level == "restricted" and restricted.sddl == ("D:P(A;;GA;;;SY)(A;;GA;;;BA)",)
    assert restricted.missing_secure_open == ()
    world = analyze_view(build_exposed_view("D:P(A;;GA;;;SY)(A;;GRGWGX;;;WD)"))
    assert world.risk.by_category("world_accessible_device")[0].severity == "high"


def test_runtime_routines_and_dynamic_resolution():
    bv = build_wdm_x64_view()
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, BASE64 + 0x4010, "MmGetSystemRoutineAddress")
    bv.write(BASE64 + 0x4800, _wide("MmCopyVirtualMemory"))
    report = analyze_view(bv)
    assert report.risk.by_category("process_memory")[0].title == "Resolves MmCopyVirtualMemory at run time"


# ------------------------------------------------------------------ driver model


def test_user_mode_binary_is_not_reported_as_a_clean_wdm_driver():
    bv = bn.BinaryView(_pe_header(subsystem=3) + bytes(0x3000), BASE64, filename="tool.exe")
    entry = bv.fake_add_function(BASE64 + 0x1000, "main", auto_named=False, params=[ARG1], mlil=[])
    bv.entry_function = entry
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, BASE64 + 0x2000, "CreateFileW")
    report = analyze_view(bv)
    assert report.driver_model == "unknown" and report.risk.level == "not assessed"
    assert report.subsystem == "WINDOWS_CUI" and report.notes[0].startswith("Not recognised as a kernel driver")
    native = bn.BinaryView(_pe_header(subsystem=1) + bytes(0x3000), BASE64, filename="drv.sys")
    native.entry_function = native.fake_add_function(BASE64 + 0x1000, "DriverEntry", auto_named=False,
                                                     params=[ARG1], mlil=[])
    assert analyze_view(native).driver_model == "WDM"


# ------------------------------------------------------------------ robustness


def test_missing_handler_function_is_created_and_reported():
    bv = build_wdm_x64_view()
    bv.functions = [f for f in bv.functions if f.start != WDM["DeviceControl"]]
    report, _ = run_analysis(bv)
    assert bv.created_functions == [WDM["DeviceControl"]] and bv.analysis_waits >= 2
    assert report.applied.functions_created == (WDM["DeviceControl"],)
    assert any("Created a function at handler address 0x140001500" in n for n in report.notes)
    assert report.handlers[0].facts is not None


def test_function_creation_failure_and_skipped_analysis():
    bv = build_wdm_x64_view()
    bv.functions = [f for f in bv.functions if f.start != WDM["DeviceControl"]]

    def refuse(addr, plat=None):
        raise RuntimeError("no platform")

    bv.create_user_function = refuse
    report = analyze_view(bv)
    assert any("Could not create a function at handler address 0x140001500" in n for n in report.notes)
    skipped = build_wdm_x64_view()
    skipped.get_function_at(WDM["DeviceControl"]).analysis_skipped = True
    report = analyze_view(skipped)
    assert skipped.get_function_at(WDM["DeviceControl"]).analysis_skipped is False
    assert any("re-enabled for this handler" in n for n in report.notes)
    kept = build_wdm_x64_view()
    kept.get_function_at(WDM["DeviceControl"]).analysis_skipped = True
    report = analyze_view(kept, AnalysisOptions(create_missing_functions=False))
    assert any("analyse it anyway" in n for n in report.notes)


def test_truncated_handler_il_is_noted():
    bv = build_wdm_x64_view()
    dc = bv.get_function_at(WDM["DeviceControl"])
    dc._mlil._instructions.extend(M("NOP", WDM["DeviceControl"] + 0x70 + i) for i in range(1200))
    report = analyze_view(bv, AnalysisOptions(max_il_nodes=1000))
    assert any("IOCTL codes and handler facts from it may be incomplete" in n for n in report.notes)


def test_wait_for_analysis():
    bv = build_wdm_x64_view()
    messages = []
    assert wait_for_analysis(bv, messages.append) is None and bv.analysis_waits == 1
    assert messages == ["waiting for Binary Ninja's analysis"]
    bv.analysis_state = bn.AnalysisState.AnalyzeState
    assert "was not idle (AnalyzeState)" in wait_for_analysis(bv)
    report, _ = run_analysis(bv)
    assert any("was not idle" in n for n in report.notes)

    def fail():
        raise RuntimeError("busy")

    bv.update_analysis_and_wait = fail
    assert "failed" in wait_for_analysis(bv, lambda m: (_ for _ in ()).throw(RuntimeError()))


# ---------------------------------------------------------------- ioctl tables


def test_table_driven_dispatch_is_read_from_the_view():
    bv = build_wdm_x64_view()
    table = BASE64 + 0x4400
    for index, code in enumerate((0x9C402000, 0x9C402004, 0x9C402008)):
        entry = code.to_bytes(4, "little") + bytes(4) + (WDM["Helper"] + 0x10 * index).to_bytes(8, "little")
        bv.write(table + 16 * index, entry)
    dc = WDM["DeviceControl"]
    ptr = var("p", 80)
    bv.get_function_at(dc)._mlil._instructions[3:3] = [
        M("SET_VAR", dc + 0x10, dest=ptr, src=p(table)),
        M("IF", dc + 0x14, condition=M("CMP_E", size=4, left=load(v(ptr), 4), right=v(RCX, 4)), true=1, false=2),
        M("SET_VAR", dc + 0x18, dest=ptr, src=add(v(ptr), c(16))),
    ]
    report = analyze_view(bv)
    table_sites = [s for s in report.ioctls if s.context == "table"]
    assert [(s.code, s.handler) for s in table_sites] == [(0x9C402000, WDM["Helper"]), (0x9C402004, WDM["Helper"] + 0x10),
                                                          (0x9C402008, WDM["Helper"] + 0x20)]
    assert any("IOCTL dispatch table at 0x140004400" in n for n in report.notes)


def test_heuristic_mode_scans_data_for_tables():
    bv = bn.BinaryView(bytes(0x8000), BASE64, filename="t.sys")
    bv.fake_add_section(".text", BASE64 + 0x1000, 0x1000, bn.SectionSemantics.ReadOnlyCodeSectionSemantics)
    bv.fake_add_section(".rdata", BASE64 + 0x4000, 0x1000, bn.SectionSemantics.ReadOnlyDataSectionSemantics)
    handlers = [BASE64 + 0x1800 + 0x10 * i for i in range(3)]
    for index, code in enumerate((0x9C402000, 0x9C402004, 0x9C402008)):
        bv.write(BASE64 + 0x4100 + 16 * index, code.to_bytes(4, "little") + bytes(4) + handlers[index].to_bytes(8, "little"))
        bv.fake_add_function(handlers[index], mlil=[])
    entry = bv.fake_add_function(BASE64 + 0x1000, "DriverEntry", auto_named=False, params=[ARG1, ARG2], mlil=[
        M("STORE_STRUCT", BASE64 + 0x1004, size=8, dest=v(ARG1), offset=0xE0, src=p(BASE64 + 0x1200)),
    ])
    bv.entry_function = entry
    bv.fake_add_function(BASE64 + 0x1200, params=[ARG1, ARG2], mlil=[M("RET", BASE64 + 0x1204, src=[])])
    report = analyze_view(bv)
    assert sorted(s.code for s in report.ioctls) == [0x9C402000, 0x9C402004, 0x9C402008]
    assert all(s.context == "table" and s.confidence == "medium" for s in report.ioctls)
    assert any("Possible IOCTL dispatch table" in n for n in report.notes)


# ------------------------------------------------------------------ x64 __try check


def test_probe_outside_try_is_reported():
    bv = build_wdm_x64_view()
    header = _pe_header(exception=(0x5800, 12))
    bv.write(BASE64, header)
    bv.write(BASE64 + 0x5800, (0x1500).to_bytes(4, "little") + (0x1600).to_bytes(4, "little")
             + (0x5900).to_bytes(4, "little"))
    bv.write(BASE64 + 0x5900, bytes([1 | (1 << 3), 0, 0, 0]) + (0x1F00).to_bytes(4, "little") + (1).to_bytes(4, "little")
             + b"".join(x.to_bytes(4, "little") for x in (0x1530, 0x1540, 1, 0x1580)))  # __try elsewhere
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, BASE64 + 0x4018, "ProbeForRead")
    dc = bv.get_function_at(WDM["DeviceControl"])
    dc._mlil._instructions.insert(3, call(WDM["DeviceControl"] + 0x14,
                                          M("IMPORT", constant=BASE64 + 0x4018), [v(RDX), c(8), c(1)]))
    report = analyze_view(bv)
    (finding,) = report.risk.by_category("probe_outside_try")
    assert finding.address == WDM["DeviceControl"] + 0x14 and finding.title == "ProbeForRead outside __try/__except"
    inside = build_wdm_x64_view()
    inside.write(BASE64, header)
    inside.write(BASE64 + 0x5800, bv.read(BASE64 + 0x5800, 0x200))
    inside.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, BASE64 + 0x4018, "ProbeForRead")
    inside.get_function_at(WDM["DeviceControl"])._mlil._instructions.insert(
        3, call(WDM["DeviceControl"] + 0x18 - 0x4, M("IMPORT", constant=BASE64 + 0x4018), [v(RDX)]))
    inside.write(BASE64 + 0x5900 + 12, (0x1510).to_bytes(4, "little"))  # now the __try covers the probe
    assert analyze_view(inside).risk.by_category("probe_outside_try") == ()


# ------------------------------------------------------------- annotation lifecycle


def test_tags_prototypes_and_enum_displays():
    bv = build_wdm_x64_view()
    address = WDM["DeviceControl"] + 0x20
    bv.arch.instruction_text[address] = ([
        bn.InstructionTextToken(bn.InstructionTextTokenType.InstructionToken, "cmp"),
        bn.InstructionTextToken(bn.InstructionTextTokenType.RegisterToken, "ecx"),
        bn.InstructionTextToken(bn.InstructionTextTokenType.OperandSeparatorToken, ", "),
        bn.InstructionTextToken(bn.InstructionTextTokenType.IntegerToken, "0x222003", 0x222003),
    ], 6)
    bv.library_types["PIRP"] = bn.Type("PIRP")
    report = analyze_view(bv)
    result = apply_report(bv, report)
    assert result.tags >= 6 and result.prototypes >= 4 and result.enum_displays == 1
    dc = bv.get_function_at(WDM["DeviceControl"])
    assert any(t.type.name == TAG_TYPE for t in dc.function_tag_list)
    assert any(t.type.name == TAG_TYPE and "0x00222003" in t.data for t in dc.address_tags[address])
    assert bv.get_tag_type(TAG_TYPE_RISK) is not None
    assert any(t.type.name == TAG_TYPE_RISK for t in dc.function_tag_list)
    # PIRP is in a type library, the other WDK names are not: they fall back to plain types
    assert dc.user_type.text == "int32_t DispatchDeviceControl(void* DeviceObject, PIRP Irp)"
    assert dc.int_displays[(address, 0x222003, 1)] == (bn.IntegerDisplayType.EnumerationDisplayType, f"id:{ENUM_NAME}")
    assert "IOCTL_00222003 = 0x00222003" in bv.user_types[ENUM_NAME].text
    entry = bv.get_function_at(WDM["DriverEntry"])
    assert entry.user_type.text == "int32_t DriverEntry(void* DriverObject, void* RegistryPath)"
    again = apply_report(bv, report)
    assert again.tags == 0 and again.prototypes == 0 and again.removed == 0
    user_typed = build_wdm_x64_view()
    user_typed.get_function_at(WDM["DeviceControl"]).user_type = bn.Type("custom")
    assert apply_report(user_typed, analyze_view(user_typed)).prototypes >= 3
    assert user_typed.get_function_at(WDM["DeviceControl"]).user_type.text == "custom"


def test_prototype_and_enum_failures_are_recorded():
    bv = build_wdm_x64_view()
    report = analyze_view(bv)
    bv.parse_type_error = SyntaxError("parser unavailable")
    result = apply_report(bv, report)
    assert result.prototypes == 0
    assert any("prototype" in e for e in result.errors) and any(ENUM_NAME in e for e in result.errors)


def test_stale_annotations_are_removed_and_remove_annotations_restores():
    bv = build_wdm_x64_view()
    report = analyze_view(bv)
    first = apply_report(bv, report)
    assert first.comments == 9 and bv.query_metadata(ANNOTATIONS_KEY)
    dc = bv.get_function_at(WDM["DeviceControl"])
    dc.set_comment_at(WDM["DeviceControl"] + 0x40, "analyst\n" + dc.get_comment_at(WDM["DeviceControl"] + 0x40))
    fewer = TriageReport(dispatch=report.dispatch, ioctls=tuple(s for s in report.ioctls if s.code != 0x222003),
                         handlers=report.handlers, risk=report.risk, entry_points=report.entry_points)
    second = apply_report(bv, fewer)
    assert second.removed >= 4  # two comments, two highlights and tags of the 0x222003 sites
    assert dc.get_comment_at(WDM["DeviceControl"] + 0x40) == "analyst"
    assert WDM["DeviceControl"] + 0x20 not in [a for a, c in dc.user_highlights.items()
                                              if c == bn.HighlightStandardColor.RedHighlightColor]
    assert not [t for t in dc.address_tags.get(WDM["DeviceControl"] + 0x20, []) if t.type.name == TAG_TYPE]
    kept = apply_report(bv, fewer, AnalysisOptions(remove_stale_annotations=False))
    assert kept.removed == 0
    bv.get_function_at(WDM["Pnp"]).name = "MyPnp"  # renamed by the user since: kept
    removed = remove_annotations(bv)
    assert removed >= 5
    assert bv.get_function_at(WDM["DeviceControl"]).name == "sub_140001500"
    assert bv.get_function_at(WDM["Pnp"]).name == "MyPnp"
    assert bv.get_function_at(WDM["DriverEntry"]).get_comment_at(WDM["DriverEntry"] + 0x10) == ""
    assert remove_annotations(bv) == 0
    bv.store_metadata(ANNOTATIONS_KEY, "{broken")
    assert remove_annotations(bv) == 0


def test_highlight_changed_by_user_is_kept():
    bv = build_wdm_x64_view()
    report = analyze_view(bv)
    apply_report(bv, report)
    dc = bv.get_function_at(WDM["DeviceControl"])
    dc.set_user_instr_highlight(WDM["DeviceControl"] + 0x20, bn.HighlightStandardColor.GreenHighlightColor)
    remove_annotations(bv)
    assert dc.user_highlights[WDM["DeviceControl"] + 0x20] == bn.HighlightStandardColor.GreenHighlightColor


def test_pdb_named_handlers_keep_their_names_and_get_a_role_comment():
    bv = build_wdm_x64_view()
    dc = bv.get_function_at(WDM["DeviceControl"])
    dc.symbol.raw_name = dc.symbol.full_name = dc.symbol.short_name = "IopVulnDeviceControl"  # auto symbol (PDB)
    result = apply_report(bv, analyze_view(bv))
    assert dc.name == "IopVulnDeviceControl" and result.function_comments == 1
    assert dc.comment == "Driver Triage: dispatch routine for IRP_MJ_DEVICE_CONTROL"
    assert apply_report(bv, analyze_view(bv)).function_comments == 0
    remove_annotations(bv)
    assert dc.comment == ""


def test_per_ioctl_callee_is_named():
    report = TriageReport(ioctls=(IoctlSite(0x222003, 0x140001520, WDM["DeviceControl"], "case", "high", 14, True,
                                            0x140001540, WDM["Helper"]),
                                  IoctlSite(0x222007, 0x140001530, WDM["DeviceControl"], "case", "high", 14, True,
                                            0x140001550, WDM["Pnp"]),
                                  IoctlSite(0x22200B, 0x140001538, WDM["DeviceControl"], "case", "high", 14, True,
                                            0x140001558, WDM["Pnp"])))
    bv = build_wdm_x64_view()
    renamed = dict(apply_report(bv, report, AnalysisOptions(annotate=False, highlight=False, add_tags=False)).renamed)
    assert renamed == {WDM["Helper"]: "Ioctl_00222003"}  # Pnp handles two codes: not renamed


def test_tags_without_tag_api_and_failures():
    bv = build_wdm_x64_view()
    bv.get_tag_type = None
    assert apply_report(bv, analyze_view(bv)).tags == 0
    broken = build_wdm_x64_view()
    report = analyze_view(broken)
    broken.create_tag_type = lambda name, icon: (_ for _ in ()).throw(RuntimeError("no"))
    assert apply_report(broken, report).tags == 0
    data_tag = build_wdm_x64_view()
    site = IoctlSite(0x222003, BASE64 + 0x6000, 0, "cmp", "high")
    result = apply_report(data_tag, TriageReport(ioctls=(site,)), AnalysisOptions(annotate=False, highlight=False))
    assert result.tags == 1 and data_tag.data_tags[BASE64 + 0x6000][0].type.name == TAG_TYPE
    remove_annotations(data_tag)
    assert data_tag.data_tags[BASE64 + 0x6000] == []


# ------------------------------------------------------------- decode constants


def test_decode_constants_with_confidence_uses_il_constants():
    bv = build_wdm_x64_view()
    address = WDM["DeviceControl"] + 0x20
    dc = bv.get_function_at(WDM["DeviceControl"])
    dc.constants[address] = [bn.ConstantReference(0x00070000), bn.ConstantReference(5)]

    class LLIL:
        def __init__(self, value, src=None):
            self.operation = bn.MediumLevelILOperation.MLIL_CONST
            self.value = bn.RegisterValue(bn.RegisterValueType.ConstantValue, value)
            self.src = src
            self.mlil = None

    dc.llil[address] = LLIL(0, LLIL(0x9C402000))
    found = decode_constants_with_confidence(bv, address)
    # 0x00070000 is documented (IOCTL_DISK_GET_DRIVE_GEOMETRY) but its zero low word is just as typical of
    # flags and sizes, so without IoControlCode data flow it stays low confidence
    assert [(c.info.code, c.confidence) for c in found] == [(0x00070000, "low"), (0x9C402000, "high")]
    bv.arch = None
    assert [c.info.code for c in decode_constants_with_confidence(bv, address)] == [0x00070000, 0x9C402000]
    comment = comment_constants_at(build_wdm_x64_view(), address)
    assert comment == []
    view = build_wdm_x64_view()
    view.get_function_at(WDM["DeviceControl"]).constants[address] = [bn.ConstantReference(0x222003)]
    assert [c.info.code for c in comment_constants_at(view, address)] == [0x222003]
    assert "IOCTL 0x00222003" in view.get_function_at(WDM["DeviceControl"]).get_comment_at(address)
    assert "[high confidence]" in view.get_function_at(WDM["DeviceControl"]).get_comment_at(address)

    class Broken:
        start = address

        def get_constants_referenced_by(self, addr):
            raise RuntimeError("x")

        def get_llil_at(self, addr):
            raise RuntimeError("x")

    assert bn_adapter._il_constants(Broken(), address) == set()


def test_class_driver_notes_and_no_entry_prototype_for_user_mode():
    bv = build_wdm_x64_view()
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, BASE64 + 0x4030, "FltRegisterFilter")
    assert any("file-system minifilter" in n for n in analyze_view(bv).notes)
    tool = bn.BinaryView(_pe_header(subsystem=3) + bytes(0x3000), BASE64, filename="tool.exe")
    tool.entry_function = tool.fake_add_function(BASE64 + 0x1000, params=[ARG1], mlil=[])
    apply_report(tool, analyze_view(tool))
    assert tool.get_function_at(BASE64 + 0x1000).user_type is None


def test_fast_io_member_written_by_an_unfollowed_function():
    bv = build_wdm_x64_view()
    fast_table, fast_dc, init = BASE64 + 0x6000, BASE64 + 0x1900, BASE64 + 0x1A00
    entry = bv.get_function_at(WDM["DriverEntry"])
    entry._mlil._instructions.insert(0, M("STORE_STRUCT", WDM["DriverEntry"], size=8, dest=v(ARG1), offset=0x50,
                                          src=p(fast_table)))
    writer = bv.fake_add_function(init, mlil=[M("STORE", init + 4, size=8, dest=p(fast_table + 0x50), src=p(fast_dc))])
    bv.fake_add_code_ref(fast_table + 0x50, writer, init + 4)
    bv.fake_add_function(fast_dc, params=[var(f"p{i}", 90 + i) for i in range(9)], mlil=[])
    assert analyze_view(bv).dispatch.fast_io_device_control == fast_dc


def test_probe_name_through_an_iat_load():
    bv = build_wdm_x64_view()
    bv.write(BASE64, _pe_header(exception=(0x5800, 12)))
    bv.write(BASE64 + 0x5800, (0x1500).to_bytes(4, "little") + (0x1600).to_bytes(4, "little")
             + (0x5900).to_bytes(4, "little"))
    bv.write(BASE64 + 0x5900, bytes([1 | (1 << 3), 0, 0, 0]) + (0x1F00).to_bytes(4, "little") + (1).to_bytes(4, "little")
             + b"".join(x.to_bytes(4, "little") for x in (0x1530, 0x1540, 1, 0x1580)))
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, BASE64 + 0x4018, "ProbeForWrite")
    bv.get_function_at(WDM["DeviceControl"])._mlil._instructions.insert(
        3, call(WDM["DeviceControl"] + 0x14, load(M("IMPORT", constant=BASE64 + 0x4018)), [v(RDX)]))
    (finding,) = analyze_view(bv).risk.by_category("probe_outside_try")
    assert finding.title == "ProbeForWrite outside __try/__except"
