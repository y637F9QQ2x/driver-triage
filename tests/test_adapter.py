"""bn_adapter tests against the fake binaryninja package."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest
from _samples import (
    BASE64,
    KMDF,
    WDM,
    WDM32,
    H,
    M,
    build_kmdf_x64_view,
    build_wdm_x64_view,
    build_wdm_x86_view,
    c,
    call,
    p,
    v,
    var,
)

from driver_triage import bn_adapter
from driver_triage.bn_adapter import (
    ANNOTATIONS_KEY,
    METADATA_KEY,
    AnalysisCancelled,
    ApplyResult,
    ILConverter,
    analyze_view,
    apply_report,
    collect_imports,
    decode_constants_at,
    find_entry_functions,
    find_wdf_bind_info,
    load_stored_report,
    remove_annotations,
    run_analysis,
    store_report,
    view_image_base,
    view_pointer_size,
)
from driver_triage.core.annotations import AnnotationLog
from driver_triage.core.flow import MAX_TRAVERSAL_NODES
from driver_triage.core.il import ILExpr, ILVar
from driver_triage.core.options import AnalysisOptions
from driver_triage.core.report import TriageReport
from driver_triage.core.risk import DANGEROUS_IMPORTS

# --------------------------------------------------------------------------- converter


def test_converter_maps_operations_variables_and_names():
    bv = build_wdm_x64_view()
    conv = ILConverter(bv)
    arg1 = var("arg1", 1)
    instr = M("STORE_STRUCT", 0x10, size=8, dest=v(arg1), offset=0xE0, src=p(WDM["DeviceControl"]))
    expr = conv.expr(instr)
    assert expr.op == "STORE_STRUCT" and expr.address == 0x10 and expr.size == 8
    dest = expr.get("dest")
    assert dest.op == "VAR" and dest.get("var") == ILVar("register:0:1", "arg1", "register", 1)
    assert expr.get("offset") == 0xE0
    src = expr.get("src")
    assert src.op == "CONST_PTR" and src.get("constant") == WDM["DeviceControl"]
    assert src.get("name") == "sub_140001500"  # symbol attached for pointer constants
    imp = conv.expr(M("IMPORT", constant=WDM["IAT_MmMapIoSpace"]))
    assert imp.get("name") == "MmMapIoSpace"
    assert conv.expr(M("CONST", constant=WDM["IAT_MmMapIoSpace"])).get("name") is None  # plain integers are not named
    assert conv.expr(M("CONST_PTR", constant=0x12345)).get("name") is None
    stack_var = conv.var(var("var_28", -0x28, bn.VariableSourceType.StackVariableSourceType))
    assert stack_var.kind == "stack" and stack_var.storage == -0x28
    flag = conv.var(var("z", 3, bn.VariableSourceType.FlagVariableSourceType))
    assert flag.kind == "flag"
    other = conv.var(var("cv", 3, bn.VariableSourceType.CompositeReturnValueSourceType))
    assert other.kind == "other"


def test_converter_fallback_without_detailed_operands_matches():
    conv = ILConverter(build_wdm_x64_view())
    arg1 = var("arg1", 1)
    detailed = M("STORE_STRUCT", 0x10, dest=v(arg1), offset=0xE0, src=p(0x1200))
    positional = M("STORE_STRUCT", 0x10, detailed=False, dest=v(arg1), offset=0xE0, src=p(0x1200))
    assert conv.expr(positional) == conv.expr(detailed)
    intrinsic = conv.expr(M("INTRINSIC", detailed=False, output=[], intrinsic=object(), params=[]))
    assert intrinsic.fields == (("output", ()), ("intrinsic", None), ("params", ()))
    unknown = conv.expr(M("TRAP", detailed=False, vector=5, extra=[]))
    assert unknown.fields == (("operand0", 5), ("operand1", ()))
    binary = conv.expr(M("CMP_E", detailed=False, left=c(1), right=c(2)))
    assert [name for name, _ in binary.fields] == ["left", "right"]


def test_converter_values_ssa_dicts_and_unknowns():
    conv = ILConverter(build_wdm_x64_view())
    arg1 = var("arg1", 1)
    instr = M("JUMP_TO", 0x20, dest=M("VAR_SSA", var=bn.SSAVariable(arg1, 3)), targets={2: 0x30, 1: 0x40})
    expr = conv.expr(instr)
    assert expr.get("dest").get("var").ident == "register:0:1"
    assert expr.get("targets") == ((2, 0x30), (1, 0x40))
    weird = conv.expr(M("NOP", detailed=True, blob=b"bytes", flt=1.5, text="t", nothing=None, obj=object()))
    assert weird.get("blob") is None and weird.get("flt") == 1.5 and weird.get("text") == "t"


class _Broken:
    operation = bn.MediumLevelILOperation.MLIL_NOP
    address = 0x99

    @property
    def detailed_operands(self):
        raise RuntimeError("boom")

    @property
    def operands(self):
        raise RuntimeError("boom")


def test_converter_survives_failing_properties():
    conv = ILConverter(build_wdm_x64_view())
    assert conv.expr(_Broken()) == ILExpr("NOP", (), 0x99, 0)


def test_converter_budget_and_depth_limits():
    bv = build_wdm_x64_view()
    node = c(1)
    for _ in range(200):
        node = M("NEG", src=node)
    deep = ILConverter(bv, max_depth=10).expr(node)
    depth = 0
    while deep.op == "NEG":
        deep = deep.get("src")
        depth += 1
    assert deep.op == "TRUNCATED" and depth == 11
    func = bv.fake_add_function(0x140007000, mlil=[M("NOP", 0x140007000 + i) for i in range(50)])
    small = ILConverter(bv, max_nodes=5).mlil_function(func)
    assert small.truncated and len(small.body) <= 6


def test_converter_function_caching_and_failures():
    bv = build_wdm_x64_view()
    conv = ILConverter(bv)
    func = bv.get_function_at(WDM["DriverEntry"])
    first = conv.mlil_function(func)
    assert first is conv.mlil_function(func)
    assert first.name == "DriverEntry" and len(first.params) == 2 and first.level == "mlil"
    broken = bv.fake_add_function(0x140007100, mlil_error=True)
    assert conv.mlil_function(broken) is None
    no_hlil = bv.get_function_at(WDM["DriverEntry"])
    assert conv.hlil_function(no_hlil) is None
    dc = conv.hlil_function(bv.get_function_at(WDM["DeviceControl"]))
    assert dc.level == "hlil" and dc.body[0].op == "BLOCK"


# ----------------------------------------------------------------------- view helpers


def test_view_helpers():
    bv = build_wdm_x64_view()
    assert view_pointer_size(bv) == 8
    assert view_pointer_size(build_wdm_x86_view()) == 4
    assert view_image_base(bv) == 0x140000000
    assert [f.start for f in find_entry_functions(bv)] == [WDM["GsDriverEntry"], WDM["DriverEntry"]]
    assert collect_imports(bv) == ["IoCreateDevice", "IofCompleteRequest", "MmMapIoSpace"]
    assert collect_imports(build_wdm_x86_view()) == ["ProbeForRead"]

    class Odd:
        arch = None
        address_size = 3
        image_base = -1
        start = 0x1000

    assert view_pointer_size(Odd()) == 8
    assert view_image_base(Odd()) == 0x1000


# ------------------------------------------------------------------------------ WDM


def test_analyze_wdm_x64_end_to_end():
    bv = build_wdm_x64_view()
    report = analyze_view(bv)
    assert report.driver_model == "WDM"
    assert report.pointer_size == 8 and report.image_base == 0x140000000
    assert report.view_name == "vuln.sys"
    assert report.entry_points == (WDM["GsDriverEntry"], WDM["DriverEntry"])
    assert report.dispatch.majors == {0: WDM["CreateClose"], 2: WDM["CreateClose"], 14: WDM["DeviceControl"],
                                      27: WDM["Pnp"]}
    assert report.dispatch.unload == WDM["Unload"]
    assert report.dispatch.overwritten == ()
    assert [(s.code, s.address, s.context) for s in report.ioctls] == [
        (0x222003, WDM["DeviceControl"] + 0x20, "cmp"),
        (0x222003, WDM["DeviceControl"] + 0x40, "case"),
        (0x222007, WDM["Helper"] + 0x10, "cmp"),
        (0x22200B, WDM["DeviceControl"] + 0x50, "case"),
        (0x9C40E400, WDM["DeviceControl"] + 0x28, "cmp"),
    ]
    assert {s.function for s in report.ioctls} == {WDM["DeviceControl"], WDM["Helper"]}
    handler = report.handlers[0]
    assert handler.major == 14 and handler.framework == "wdm"
    assert handler.facts.reads_type3_input_buffer and handler.facts.reads_io_control_code
    assert {"IofCompleteRequest", "MmMapIoSpace"} <= handler.facts.referenced_names
    assert report.risk.level == "critical"
    categories = {f.category for f in report.risk.findings}
    assert {"unvalidated_user_buffer", "method_neither", "file_any_access", "physical_memory"} <= categories
    assert len(report.risk.by_category("method_neither")) == 3
    assert report.wdf is None and report.callbacks == () and report.wdf_calls == ()
    assert analyze_view(bv) == report  # deterministic and read-only


def test_apply_wdm_x64_and_idempotence():
    bv = build_wdm_x64_view()
    report = analyze_view(bv)
    result = apply_report(bv, report)
    assert result.renamed == [(WDM["Unload"], "DriverUnload"), (WDM["DeviceControl"], "DispatchDeviceControl"),
                              (WDM["Pnp"], "DispatchPnp")]
    assert bv.get_function_at(WDM["CreateClose"]).name == "MyCreateClose"  # user names are kept
    assert bv.get_function_at(WDM["DeviceControl"]).name == "DispatchDeviceControl"
    assert result.comments == 9 and result.highlights == 4 and not result.errors
    entry = bv.get_function_at(WDM["DriverEntry"])
    assert entry.get_comment_at(WDM["DriverEntry"] + 0x10) == \
        "DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = 0x140001500"
    dc = bv.get_function_at(WDM["DeviceControl"])
    assert dc.get_comment_at(WDM["DeviceControl"] + 0x20) == \
        "IOCTL 0x00222003 = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)"
    assert dc.user_highlights[WDM["DeviceControl"] + 0x20] == bn.HighlightStandardColor.RedHighlightColor
    assert WDM["DeviceControl"] + 0x28 not in dc.user_highlights  # buffered IOCTL is not highlighted
    assert bv.undo_log == ["begin", "commit"]
    again = apply_report(bv, report)
    assert again.renamed == [] and again.comments == 0


def test_apply_respects_options_and_existing_comments():
    bv = build_wdm_x64_view()
    report = analyze_view(bv)
    dc = bv.get_function_at(WDM["DeviceControl"])
    dc.set_comment_at(WDM["DeviceControl"] + 0x20, "analyst note")
    result = apply_report(bv, report, AnalysisOptions(rename_handlers=False, highlight=False))
    assert result.renamed == [] and result.highlights == 0
    assert dc.get_comment_at(WDM["DeviceControl"] + 0x20).splitlines()[0] == "analyst note"
    assert len(dc.get_comment_at(WDM["DeviceControl"] + 0x20).splitlines()) == 2
    nothing = apply_report(build_wdm_x64_view(), report,
                           AnalysisOptions(rename_handlers=False, annotate=False, highlight=False, add_tags=False,
                                           apply_prototypes=False, apply_ioctl_enum=False))
    assert nothing == ApplyResult()


def test_rename_avoids_name_collisions():
    bv = build_wdm_x64_view()
    bv.fake_add_function(0x140007000, "DispatchDeviceControl", auto_named=False)
    result = apply_report(bv, analyze_view(bv))
    assert (WDM["DeviceControl"], "DispatchDeviceControl_140001500") in result.renamed


def test_fsctl_handler_is_scanned_and_shared_handlers_deduplicated():
    bv = bn.BinaryView(bytes(0x4000), 0x140000000, filename="fs.sys")
    arg1, arg2, rcx = var("arg1", 1), var("arg2", 2), var("rcx", 4)
    shared = 0x140001200
    entry = bv.fake_add_function(0x140001000, "DriverEntry", auto_named=False, params=[arg1, arg2], mlil=[
        M("STORE_STRUCT", 0x140001010, size=8, dest=v(arg1), offset=0x70 + 13 * 8, src=p(shared)),
        M("STORE_STRUCT", 0x140001014, size=8, dest=v(arg1), offset=0x70 + 14 * 8, src=p(shared)),
    ])
    bv.entry_function = entry
    bv.fake_add_function(shared, params=[arg1, arg2], mlil=[
        M("IF", shared + 0x10, condition=M("CMP_E", size=4, left=v(rcx, 4), right=c(0x00090073, 4)),
          true=1, false=2),
    ])
    report = analyze_view(bv)
    assert [s.code for s in report.ioctls] == [0x00090073]  # FSCTL_GET_RETRIEVAL_POINTERS
    assert [h.major for h in report.handlers] == [13, 14]
    assert len(report.risk.by_category("no_probe_observed")) == 1
    assert apply_report(bv, report).renamed == [(shared, "DispatchFileSystemControlDeviceControl")]


def test_analyze_wdm_x86_with_probe():
    bv = build_wdm_x86_view()
    report = analyze_view(bv)
    assert report.pointer_size == 4
    assert report.dispatch.majors == {0: WDM32["Create"], 14: WDM32["DeviceControl"]}
    assert report.dispatch.unload == WDM32["Unload"]
    assert [s.code for s in report.ioctls] == [0x222003]
    facts = report.handlers[0].facts
    assert facts.reads_type3_input_buffer and facts.reads_io_control_code
    assert "ProbeForRead" in facts.referenced_names
    assert not report.risk.by_category("unvalidated_user_buffer")
    assert report.risk.by_category("probe_observed")


# ----------------------------------------------------------------------------- KMDF


def test_find_wdf_bind_info():
    bv = build_kmdf_x64_view()
    address, info = find_wdf_bind_info(bv, 8, 0x140000000)
    assert address == KMDF["BindInfo"]
    assert str(info.version) == "1.15.0" and info.func_count == 444
    assert info.func_table_va == KMDF["WdfFunctions"] and info.func_table_rva == 0x5100
    assert find_wdf_bind_info(build_wdm_x64_view(), 8, 0x140000000) is None


def test_analyze_kmdf_x64_end_to_end():
    bv = build_kmdf_x64_view()
    report = analyze_view(bv)
    assert report.driver_model == "KMDF"
    assert report.wdf_bind_info_address == KMDF["BindInfo"]
    assert report.dispatch.unload == KMDF["FxStubDriverUnload"] and report.dispatch.entries == ()
    assert [(cb.name, cb.target, cb.source) for cb in report.callbacks] == [
        ("EvtDriverDeviceAdd", KMDF["EvtDriverDeviceAdd"], "WdfDriverCreate"),
        ("EvtIoDeviceControl", KMDF["EvtIoDeviceControl"], "WdfIoQueueCreate"),
    ]
    assert [(c.address, c.name) for c in report.wdf_calls] == [
        (KMDF["DriverEntry"] + 0x10, "WdfDriverCreate"),
        (KMDF["EvtDriverDeviceAdd"] + 0x08, "WdfDeviceInitAssignName"),
        (KMDF["EvtDriverDeviceAdd"] + 0x0C, "WdfDeviceCreate"),
        (KMDF["EvtDriverDeviceAdd"] + 0x18, "WdfIoQueueCreate"),
        (KMDF["EvtIoDeviceControl"] + 0x40, "WdfRequestRetrieveUnsafeUserInputBuffer"),
        (KMDF["EvtIoDeviceControl"] + 0x48, "WdfRequestGetParameters"),   # resolved through the CFG thunk
        (KMDF["EvtIoDeviceControl"] + 0x50, "WdfRequestComplete"),
    ]
    assert [(s.code, s.context) for s in report.ioctls] == [(0x222000, "case"), (0x222003, "case")]
    handler = report.handlers[0]
    assert handler.framework == "kmdf" and handler.address == KMDF["EvtIoDeviceControl"]
    assert "WdfRequestRetrieveUnsafeUserInputBuffer" in handler.facts.referenced_names
    critical = report.risk.by_category("unvalidated_user_buffer")
    assert critical and critical[0].severity == "critical"
    assert TriageReport.from_json(report.to_json()) == report


def test_apply_kmdf_symbols_types_and_comments():
    bv = build_kmdf_x64_view()
    report = analyze_view(bv)
    result = apply_report(bv, report)
    assert result.renamed == [(KMDF["FxStubDriverUnload"], "DriverUnload"),
                              (KMDF["EvtDriverDeviceAdd"], "EvtDriverDeviceAdd"),
                              (KMDF["EvtIoDeviceControl"], "EvtIoDeviceControl")]
    assert result.symbols == 1 and result.types_defined and not result.errors
    assert bv.get_symbol_at(KMDF["WdfFunctions"]).name == "WdfFunctions_01015"
    assert "WDFFUNCTIONS" in bv.user_types
    assert bv.user_types["WDFFUNCTIONS"].text.count("void*") == 444
    assert bv.get_data_var_at(KMDF["WdfFunctions"]).type.text == "struct WDFFUNCTIONS*"
    entry = bv.get_function_at(KMDF["DriverEntry"])
    assert entry.get_comment_at(KMDF["DriverEntry"] + 0x10).splitlines() == [
        "KMDF: WdfDriverCreate", "EvtDriverDeviceAdd = 0x140002000"]
    assert result.comments == 11 and result.highlights == 1


def test_apply_kmdf_type_failure_is_reported_not_raised():
    bv = build_kmdf_x64_view()
    bv.parse_type_error = SyntaxError("parser unavailable")
    result = apply_report(bv, analyze_view(bv))
    assert not result.types_defined
    assert any("WDFFUNCTIONS" in error for error in result.errors)
    assert result.symbols == 1 and result.renamed
    skip_types = apply_report(build_kmdf_x64_view(), analyze_view(build_kmdf_x64_view()),
                              AnalysisOptions(define_wdf_types=False))
    assert not skip_types.types_defined and not skip_types.errors


def test_wdf_type_definition_falls_back_to_parse_type_string():
    bv = build_kmdf_x64_view()
    bv.parse_types_from_string = None  # older API without the multi-type parser
    result = apply_report(bv, analyze_view(bv))
    assert result.types_defined
    assert bv.user_types["WDFFUNCTIONS"].text.startswith("struct WDFFUNCTIONS")
    other = build_kmdf_x64_view()
    other.parse_types_from_string = lambda text: bn.BasicTypeParserResult({"Unrelated": object()}, {}, {})
    assert apply_report(other, analyze_view(other)).types_defined


def test_kmdf_budget_note_for_many_wdf_users():
    bv = build_kmdf_x64_view()
    report = analyze_view(bv, AnalysisOptions(max_functions=2))
    assert any("Function budget of 2 reached" in note for note in report.notes)


def test_kmdf_existing_user_symbol_is_kept():
    bv = build_kmdf_x64_view()
    bv.fake_add_symbol(bn.SymbolType.DataSymbol, KMDF["WdfFunctions"], "MyTable", auto=False)
    result = apply_report(bv, analyze_view(bv), AnalysisOptions(define_wdf_types=False))
    assert result.symbols == 0 and bv.get_symbol_at(KMDF["WdfFunctions"]).name == "MyTable"


def test_kmdf_without_code_refs_scans_all_functions():
    bv = build_kmdf_x64_view()
    bv._code_refs.clear()
    report = analyze_view(bv)
    assert len(report.wdf_calls) == 7 and len(report.callbacks) == 2


def test_wdf_import_without_bind_info_adds_note():
    bv = build_wdm_x64_view()
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, 0x140004010, "WdfVersionBind")
    report = analyze_view(bv)
    assert report.driver_model == "KMDF" and report.wdf is None
    assert any("WdfVersionBind" in note for note in report.notes)


# ---------------------------------------------------------------- robustness / misc


def test_empty_view():
    report = analyze_view(bn.BinaryView())
    assert report.driver_model == "unknown"
    assert "No entry function or DriverEntry symbol found." in report.notes
    assert report.risk.level == "not assessed"  # nothing recovered is not a clean bill of health


def test_missing_handler_function_and_unavailable_il():
    bv = build_wdm_x64_view()
    bv.functions = [f for f in bv.functions if f.start != WDM["DeviceControl"]]
    bv.fake_add_function(WDM["SetupPnp"] + 0x800, mlil_error=True)
    report = analyze_view(bv, AnalysisOptions(create_missing_functions=False))
    assert any("No function defined at handler address 0x140001500" in note for note in report.notes)
    assert report.handlers[0].facts is None
    assert bv.created_functions == []
    broken = build_wdm_x64_view()
    broken.get_function_at(WDM["DriverEntry"])._mlil_error = True
    notes = analyze_view(broken).notes
    assert any("MLIL unavailable for function at 0x140001100" in note for note in notes)


def test_truncation_and_budget_notes():
    bv = build_wdm_x64_view()
    report = analyze_view(bv, AnalysisOptions(max_functions=1))
    assert any("Function budget of 1 reached" in note for note in report.notes)
    report = analyze_view(bv, AnalysisOptions(max_il_nodes=1000, max_call_depth=0))
    # depth 0: DriverEntry is still scanned as a named entry, but its SetupPnp() helper is not followed
    assert 14 in report.dispatch.majors and 27 not in report.dispatch.majors
    big = build_wdm_x64_view()
    big.entry_function = big.fake_add_function(0x140007000, "Big", auto_named=False, params=[var("arg1", 1)],
                                               mlil=[M("NOP", 0x140007000)] * 1500)
    assert any("exceeded the node budget" in note for note in analyze_view(big, AnalysisOptions(max_il_nodes=1000)).notes)


def test_progress_and_cancellation():
    bv = build_wdm_x64_view()
    messages = []
    analyze_view(bv, progress=messages.append)
    assert messages[:2] == ["collecting imports", "recovering dispatch routines"]
    assert "assessing risk" in messages
    with pytest.raises(AnalysisCancelled):
        analyze_view(bv, cancelled=lambda: True)

    def explode():
        raise RuntimeError("callback failure is ignored")

    assert analyze_view(bv, progress=lambda _m: explode(), cancelled=explode).driver_model == "WDM"


def test_run_analysis_persists_report_and_loads_it_back():
    bv = build_wdm_x64_view()
    report, applied = run_analysis(bv)
    assert applied.renamed
    stored = bv.query_metadata(METADATA_KEY)
    assert isinstance(stored, str)
    assert load_stored_report(bv) == report
    quiet, applied_quiet = run_analysis(build_wdm_x64_view(),
                                        AnalysisOptions(rename_handlers=False, annotate=False, highlight=False,
                                                        add_tags=False, apply_prototypes=False,
                                                        apply_ioctl_enum=False, define_wdf_types=False))
    assert applied_quiet == ApplyResult() and quiet.driver_model == "WDM"


def test_load_stored_report_handles_missing_and_corrupt():
    bv = build_wdm_x64_view()
    assert load_stored_report(bv) is None
    bv.store_metadata(METADATA_KEY, "{not json")
    assert load_stored_report(bv) is None
    assert any(level == "warn" for level, _ in bn.LOG_RECORDS)
    bv.store_metadata(METADATA_KEY, 12345)
    assert load_stored_report(bv) is None


def test_store_report_failure_is_logged():
    class NoMetadata:
        def store_metadata(self, key, value):
            raise RuntimeError("read-only")

    assert store_report(NoMetadata(), TriageReport()) is False
    assert any("could not store" in text for _, text in bn.LOG_RECORDS)


def test_decode_constants_at():
    bv = build_wdm_x64_view()
    address = WDM["DeviceControl"] + 0x20
    tokens = [
        bn.InstructionTextToken(bn.InstructionTextTokenType.InstructionToken, "cmp"),
        bn.InstructionTextToken(bn.InstructionTextTokenType.RegisterToken, "eax"),
        bn.InstructionTextToken(bn.InstructionTextTokenType.IntegerToken, "0x222003", 0x222003),
        bn.InstructionTextToken(bn.InstructionTextTokenType.PossibleAddressToken, "0x140001000", 0x140001000),
        bn.InstructionTextToken(bn.InstructionTextTokenType.IntegerToken, "-0x63bf1c00", -0x63BF1C00),
        bn.InstructionTextToken(bn.InstructionTextTokenType.IntegerToken, "1", 1),
    ]
    bv.arch.instruction_text[address] = (tokens, 5)
    assert [i.code for i in decode_constants_at(bv, address)] == [0x222003, 0x9C40E400]
    assert decode_constants_at(bv, address + 1) == []          # no instruction text
    assert decode_constants_at(bv, 0x10) == []                  # unmapped
    bv.arch = None
    bv.functions.clear()
    assert decode_constants_at(bv, address) == []


def test_undo_fallbacks():
    class LegacyView(bn.BinaryView):
        undoable_transaction = None

    legacy = LegacyView(bytes(0x8000), 0x140000000)
    for func in build_wdm_x64_view().functions:
        func._view = legacy
        legacy.functions.append(func)
        legacy._symbols.append(func.symbol)
    report = TriageReport(ioctls=(), dispatch=analyze_view(build_wdm_x64_view()).dispatch)
    apply_report(legacy, report)
    assert legacy.undo_log == ["begin_undo_actions", "commit_undo_actions:undo-1"]

    class NoUndo(LegacyView):
        begin_undo_actions = None
        commit_undo_actions = None

    bare = NoUndo(bytes(16), 0)
    assert apply_report(bare, TriageReport()) == ApplyResult()


def test_comments_go_to_the_closest_containing_function():
    bv = build_wdm_x64_view()
    outer = bv.fake_add_function(0x140007000, size=0x200)
    inner = bv.fake_add_function(0x140007100, size=0x40)
    report = TriageReport(ioctls=(bn_adapter.IoctlSite(0x222003, 0x140007110, 0, "cmp", "high"),))
    apply_report(bv, report, AnalysisOptions(rename_handlers=False))
    assert inner.get_comment_at(0x140007110).startswith("IOCTL 0x00222003")
    assert outer.get_comment_at(0x140007110) == ""
    assert inner.user_highlights[0x140007110] == bn.HighlightStandardColor.RedHighlightColor


def test_comment_without_function_uses_view_comment():
    bv = build_wdm_x64_view()
    report = TriageReport(ioctls=(bn_adapter.IoctlSite(0x222003, 0x140006000, 0, "cmp", "high"),))
    result = apply_report(bv, report, AnalysisOptions(rename_handlers=False))
    assert bv.get_comment_at(0x140006000).startswith("IOCTL 0x00222003")
    assert result.highlights == 0  # nothing to highlight outside functions


def test_adapter_never_imports_beyond_public_binaryninja_api():
    assert bn_adapter.binaryninja is bn


# ------------------------------------------------------------- bounds and cancellation


def _two_heuristic_handlers_view():
    """MajorFunction[14] and [15] point at two routines without IoControlCode compares,
    and .rdata holds a {code, handler} table: both handlers fall back to the data scan."""
    bv = bn.BinaryView(bytes(0x8000), BASE64, filename="t.sys")
    bv.fake_add_section(".text", BASE64 + 0x1000, 0x1000, bn.SectionSemantics.ReadOnlyCodeSectionSemantics)
    bv.fake_add_section(".rdata", BASE64 + 0x4000, 0x1000, bn.SectionSemantics.ReadOnlyDataSectionSemantics)
    handlers = [BASE64 + 0x1800 + 0x10 * i for i in range(3)]
    for index, code in enumerate((0x9C402000, 0x9C402004, 0x9C402008)):
        bv.write(BASE64 + 0x4100 + 16 * index, code.to_bytes(4, "little") + bytes(4) + handlers[index].to_bytes(8, "little"))
        bv.fake_add_function(handlers[index], mlil=[])
    arg1, arg2 = var("arg1", 1), var("arg2", 2)
    entry = bv.fake_add_function(BASE64 + 0x1000, "DriverEntry", auto_named=False, params=[arg1, arg2], mlil=[
        M("STORE_STRUCT", BASE64 + 0x1004, size=8, dest=v(arg1), offset=0x70 + 14 * 8, src=p(BASE64 + 0x1200)),
        M("STORE_STRUCT", BASE64 + 0x1008, size=8, dest=v(arg1), offset=0x70 + 15 * 8, src=p(BASE64 + 0x1300)),
    ])
    bv.entry_function = entry
    bv.fake_add_function(BASE64 + 0x1200, params=[arg1, arg2], mlil=[M("RET", BASE64 + 0x1204, src=[])])
    bv.fake_add_function(BASE64 + 0x1300, params=[arg1, arg2], mlil=[M("RET", BASE64 + 0x1304, src=[])])
    return bv


def test_data_table_scan_runs_once_per_analysis(monkeypatch):
    scans = []
    real = bn_adapter.scan_ioctl_tables

    def counting(*args, **kwargs):
        scans.append(args[1])
        assert callable(kwargs.get("check"))
        return real(*args, **kwargs)

    monkeypatch.setattr(bn_adapter, "scan_ioctl_tables", counting)
    bv = _two_heuristic_handlers_view()
    reads = []
    original_read = bv.read
    bv.read = lambda address, length: reads.append((address, length)) or original_read(address, length)
    report = analyze_view(bv)
    assert [h.major for h in report.handlers] == [14, 15]
    assert sorted(s.code for s in report.ioctls) == [0x9C402000, 0x9C402004, 0x9C402008]
    assert scans == [BASE64 + 0x4000]  # one region scan shared by both handlers
    assert reads.count((BASE64 + 0x4000, 0x1000)) == 2  # the KMDF string search and that one table scan


def test_data_table_scan_can_be_cancelled(monkeypatch):
    state = {"scanning": False}
    real = bn_adapter.scan_ioctl_tables

    def scanning(*args, **kwargs):
        state["scanning"] = True
        return real(*args, **kwargs)

    monkeypatch.setattr(bn_adapter, "scan_ioctl_tables", scanning)
    with pytest.raises(AnalysisCancelled):
        analyze_view(_two_heuristic_handlers_view(), cancelled=lambda: state["scanning"])
    assert state["scanning"]


def test_runtime_routine_search_can_be_cancelled(monkeypatch):
    bv = build_wdm_x64_view()
    bv.fake_add_symbol(bn.SymbolType.ImportAddressSymbol, BASE64 + 0x4010, "MmGetSystemRoutineAddress")
    state = {"searched": 0}
    real = bn_adapter.find_utf16_string

    def searching(data, text, **kwargs):
        if text in DANGEROUS_IMPORTS:
            assert callable(kwargs.get("check"))
            state["searched"] += 1
        return real(data, text, **kwargs)

    monkeypatch.setattr(bn_adapter, "find_utf16_string", searching)
    assert analyze_view(bv).driver_model == "WDM" and state["searched"] > 1
    state["searched"] = 0
    with pytest.raises(AnalysisCancelled):
        analyze_view(bv, cancelled=lambda: state["searched"] > 0)
    assert state["searched"] == 1  # stopped right after the first routine name


def test_long_names_and_many_notes_still_read_back():
    bv = build_wdm_x64_view()
    bv.get_function_at(WDM["DeviceControl"]).name = "H" * 600
    entry = bv.get_function_at(WDM["DriverEntry"])
    arg1 = var("arg1", 1)
    for i in range(300):  # 300 helpers whose MLIL is unavailable: one note each
        helper = 0x140010000 + 0x10 * i
        bv.fake_add_function(helper, mlil_error=True)
        entry._mlil._instructions.insert(0, call(WDM["DriverEntry"] + 0x2, p(helper), [v(arg1)]))
    report, _ = run_analysis(bv)
    assert len(report.notes) == 256 and report.notes[-1].endswith("more note(s) omitted.")
    assert report.handlers[0].name == "H" * 512
    assert {s.function_name for s in report.ioctls if s.function == WDM["DeviceControl"]} == {"H" * 512}
    stored = load_stored_report(bv)
    assert stored is not None and stored == report


def test_store_report_refuses_what_cannot_be_read_back():
    bv = build_wdm_x64_view()
    assert store_report(bv, TriageReport(notes=tuple(f"n{i}" for i in range(300)))) is False
    assert load_stored_report(bv) is None
    assert any(level == "error" and "could not be read back" in text for level, text in bn.LOG_RECORDS)
    assert store_report(bv, TriageReport()) is True and load_stored_report(bv) == TriageReport()


def test_converter_cache_is_bounded_by_nodes(monkeypatch):
    monkeypatch.setattr(bn_adapter, "_CACHE_NODE_LIMIT", 25)
    bv = build_wdm_x64_view()
    funcs = [bv.fake_add_function(0x140007000 + 0x100 * i, mlil=[M("NOP", 0x140007000 + 0x100 * i + j)
                                                               for j in range(10)]) for i in range(6)]
    conv = ILConverter(bv)
    first = [conv.mlil_function(f) for f in funcs]
    assert conv._cached_nodes <= 25 and len(conv._cache) == 2  # 10 nodes each: two trees fit
    assert conv.mlil_function(funcs[0]) is first[0]  # cached
    again = conv.mlil_function(funcs[5])  # not cached: converted again, with the same result
    assert again == first[5] and again is not first[5]
    assert conv._cached_nodes <= 25 and len(conv._cache) == 2
    assert conv.mlil_function(bv.fake_add_function(0x140008000, mlil_error=True)) is None  # failures stay cached


def test_handler_graph_traversal_follows_the_il_node_setting(monkeypatch):
    seen = []
    real = bn_adapter.analyze_handler_graph

    def spy(*args, **kwargs):
        seen.append(kwargs.get("max_nodes"))
        return real(*args, **kwargs)

    monkeypatch.setattr(bn_adapter, "analyze_handler_graph", spy)
    analyze_view(build_wdm_x64_view())
    assert seen and set(seen) == {MAX_TRAVERSAL_NODES} == {400_000}
    seen.clear()
    analyze_view(build_wdm_x64_view(), AnalysisOptions(max_il_nodes=600_000))
    assert seen and min(seen) >= 1_200_000


def test_remove_annotations_can_be_cancelled_and_resumed():
    bv = build_wdm_x64_view()
    rows = tuple((0x140006000 + i, 0, f"IOCTL note {i}") for i in range(600))
    for address, _, text in rows:
        bv.set_comment_at(address, text)
    bv.store_metadata(ANNOTATIONS_KEY, AnnotationLog(comments=rows).to_json())
    polls, messages = [], []

    def cancelled():
        polls.append(1)
        return len(polls) >= 2  # cancel at the second poll, after the first 256 rows

    assert remove_annotations(bv, progress=messages.append, cancelled=cancelled) == 256
    assert messages == ["removing annotations (0/600)", "removing annotations (256/600)"]
    assert AnnotationLog.from_json(bv.query_metadata(ANNOTATIONS_KEY)) == AnnotationLog(comments=rows[256:])
    assert bv.get_comment_at(rows[255][0]) == "" and bv.get_comment_at(rows[256][0]) == rows[256][2]
    assert bv.undo_log == ["begin", "commit"]  # what was done is one undo step
    assert remove_annotations(bv) == 344  # a second run finishes the job
    assert AnnotationLog.from_json(bv.query_metadata(ANNOTATIONS_KEY)).is_empty
    assert all(bv.get_comment_at(address) == "" for address, _, _ in rows)


def test_manual_comment_stored_during_apply_is_kept():
    bv = build_wdm_x64_view()
    report = analyze_view(bv)
    manual = (WDM["DeviceControl"] + 0x20, WDM["DeviceControl"], "IOCTL 0x00222003 [high confidence]")
    original = bv.query_metadata
    state = []

    def query(key):
        if key == ANNOTATIONS_KEY and not state:  # 'Comment Here' stores its line right after apply_report's load
            state.append(1)
            try:
                return original(key)
            finally:
                bv.store_metadata(ANNOTATIONS_KEY, AnnotationLog(manual_comments=(manual,)).to_json())
        return original(key)

    bv.query_metadata = query
    apply_report(bv, report)
    final = AnnotationLog.from_json(original(ANNOTATIONS_KEY))
    assert final.manual_comments == (manual,) and final.comments


def test_newer_annotation_log_is_not_overwritten():
    bv = build_wdm_x64_view()
    newer = json.dumps({"format": "driver-triage-annotations", "version": 2, "comments": [[1, 0, "x"]], "later": 1})
    bv.store_metadata(ANNOTATIONS_KEY, newer)
    apply_report(bv, analyze_view(bv))
    assert bv.query_metadata(ANNOTATIONS_KEY) == newer
    assert any("newer Driver Triage" in text for _, text in bn.LOG_RECORDS)
    bv.store_metadata(ANNOTATIONS_KEY, "{broken")  # a corrupt log is replaced
    apply_report(bv, analyze_view(bv))
    assert not AnnotationLog.from_json(bv.query_metadata(ANNOTATIONS_KEY)).is_empty


def test_function_lists_are_sorted_before_capping():
    bv = build_wdm_x64_view()
    extra = [bv.fake_add_function(0x140007000 + 0x10 * i, mlil=[]) for i in range(10)]
    bv.functions.reverse()  # Binary Ninja's iteration order is not the address order
    assert [f.start for f in bn_adapter._all_functions(bv, 3)] == sorted(f.start for f in bv.functions)[:3]
    target = 0x140005100
    for func in reversed(extra):
        bv.fake_add_code_ref(target, func, func.start + 4)
    assert [f.start for f in bn_adapter._functions_referencing(bv, target, 3)] == [f.start for f in extra[:3]]
    assert [f.start for f in bn_adapter._functions_referencing(bv, target, 100)] == [f.start for f in extra]
