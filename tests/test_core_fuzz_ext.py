"""Seeded fuzzing of the data-flow, graph, exposure, table, PE and report-v2 code paths.

The only exception any target may raise is :class:`ParseError` (or ``TypeError``
for a non-IL argument where documented).
"""

from __future__ import annotations

import json
import random

from driver_triage.core.annotations import AnnotationLog
from driver_triage.core.errors import ParseError
from driver_triage.core.exposure import assess_exposure, assess_sddl, decode_utf16z, parse_unicode_string, scan_device_setup
from driver_triage.core.flow import Label, analyze_function, framework_seeds
from driver_triage.core.graph import analyze_handler_graph, select_candidates
from driver_triage.core.il import ILExpr, ILFunction, ILVar
from driver_triage.core.pe import parse_pe_header, parse_scope_tables
from driver_triage.core.report import TriageReport
from driver_triage.core.risk import assess_risk
from driver_triage.core.ioctl import decode_ioctl

SEED = 1234
ITERATIONS = 1500

_OPS = ["SET_VAR", "SET_VAR_FIELD", "SET_VAR_SPLIT", "VAR_INIT", "ASSIGN", "STORE", "STORE_STRUCT", "LOAD",
        "LOAD_STRUCT", "DEREF", "DEREF_FIELD", "STRUCT_FIELD", "VAR", "VAR_FIELD", "CONST", "CONST_PTR", "IMPORT",
        "ADD", "SUB", "AND", "LSR", "LSL", "MUL", "OR", "CALL", "TAILCALL", "INTRINSIC", "ADDRESS_OF",
        "ADDRESS_OF_FIELD", "CMP_E", "CMP_NE", "CMP_UGT", "CMP_ULT", "IF", "SWITCH", "CASE", "BLOCK", "ZX", "NOP"]
_FIELDS = ["dest", "src", "left", "right", "offset", "constant", "params", "output", "values", "cases", "body",
           "name", "condition", "true", "false", "true_address", "false_address", "intrinsic", "high", "low", "var"]
_VARS = [ILVar(f"register:0:{i}", f"r{i}", "register", i) for i in range(5)] + \
        [ILVar(f"stack:0:{-8 * i}", f"var_{i}", "stack", -8 * i) for i in range(4)]
_VALUES = [0, 1, 2, 3, 0x10, 0x18, 0x20, 0x38, 0x70, 0xB8, 0x222003, 0x7FFFFFFF0000, 0xFFF, 0x3FFC, 0xFFFF0000,
           0x140003000, -8, 2 ** 64 - 1, "ProbeForRead", "memcpy", "__wrmsr", "RtlInitUnicodeString", "IoCreateDevice",
           None, True, 1.5]


def _value(rng, depth):
    roll = rng.random()
    if depth > 5 or roll < 0.3:
        return rng.choice(_VALUES)
    if roll < 0.5:
        return rng.choice(_VARS)
    if roll < 0.62:
        return tuple(_value(rng, depth + 1) for _ in range(rng.randint(0, 4)))
    return _expr(rng, depth + 1)


def _expr(rng, depth=0):
    op = rng.choice(_OPS)
    fields = tuple((rng.choice(_FIELDS), _value(rng, depth)) for _ in range(rng.randint(0, 5)))
    return ILExpr(op, fields, rng.choice([0, 0x10, rng.getrandbits(32)]), rng.choice([0, 1, 4, 8, -1]))


def _function(rng, start=0x1000):
    return ILFunction(start, "f", tuple(rng.sample(_VARS, rng.randint(0, 6))),
                      tuple(_expr(rng) for _ in range(rng.randint(0, 14))))


def test_fuzz_flow_and_graph_never_raise():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        fn = _function(rng)
        pointer_size = rng.choice([4, 8])
        seeds = rng.choice([framework_seeds("wdm"), framework_seeds("kmdf"), framework_seeds("fastio"), {},
                            {rng.randint(-1, 6): Label(rng.choice(["code", "irp", "iosl", "type3", "in_len"]))}])
        analysis = analyze_function(fn, pointer_size, seeds, strict=rng.random() < 0.5,
                                    wdf_calls={0x10: rng.choice(["WdfRequestWdmGetIrp", "WdfRequestGetParameters",
                                                                 "WdfRequestRetrieveUnsafeUserInputBuffer"])})
        for use in analysis.candidates:
            assert 0 <= use.value <= 0xFFFFFFFF or use.context == "function"
        functions = {0x1000: (fn, _function(rng)), 0x2000: (_function(rng, 0x2000), None)}
        result = analyze_handler_graph(0x1000, lambda start: functions.get(start), pointer_size=pointer_size,
                                       seeds=seeds, max_depth=rng.randint(0, 3), max_functions=rng.randint(1, 5))
        selected = select_candidates(result.candidates, result.partials)
        assert selected.mode in ("dataflow", "heuristic")
        try:
            scan_device_setup(fn, pointer_size)
        except ParseError:
            pass


def test_fuzz_strings_sddl_pe_and_scopes():
    rng = random.Random(SEED)
    pieces = ["D:", "P", "(", ")", "A", ";", "GA", "GR", "GW", "WD", "BA", "SY", "0x1F", "S:", "O:", "AU", "BU", "x"]
    for _ in range(ITERATIONS):
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))
        for target, args in ((decode_utf16z, (blob,)), (parse_unicode_string, (blob, rng.choice([4, 8, 2]))),
                             (parse_pe_header, (blob,))):
            try:
                target(*args)
            except ParseError:
                pass
        sddl = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 20)))
        assert assess_sddl(sddl).low_privilege_access in ("none", "read", "write")
        image = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 512)))
        try:
            parse_scope_tables(lambda rva, n: image[rva:rva + n], rng.randint(0, 64), rng.choice([0, 12, 24, 36]))
        except ParseError:
            pass
    assert assess_exposure([], {}).level == "unknown"


def test_fuzz_report_v2_and_annotation_log():
    report = TriageReport(view_name="f.sys")
    text = report.to_json()
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        data = json.loads(text)
        key = rng.choice(list(data))
        data[key] = rng.choice([None, -1, "x", [], {}, [1], {"level": "world"}, True, 2 ** 70])
        try:
            parsed = TriageReport.from_json(json.dumps(data))
        except ParseError:
            continue
        assert TriageReport.from_json(parsed.to_json()) == parsed
        log = {"format": "driver-triage-annotations", rng.choice(["comments", "tags", "renames"]):
               rng.choice([[], [[1, 2, "x"]], [[1, "x"]], [["a"]], "bad", [[1, 2, 3, 4]]])}
        try:
            AnnotationLog.from_json(json.dumps(log))
        except ParseError:
            pass


def test_fuzz_assess_risk_with_context():
    rng = random.Random(SEED)
    for _ in range(300):
        codes = [decode_ioctl(rng.getrandbits(32)) for _ in range(rng.randint(0, 6))]
        majors = {c.code: rng.sample([13, 14, 15], rng.randint(0, 2)) for c in codes}
        report = assess_risk(codes, {}, code_majors=majors, method_unchecked=rng.random() < 0.5,
                             runtime_routines=["MmMapIoSpace", "", "x"])
        assert 0 <= report.score <= 100
