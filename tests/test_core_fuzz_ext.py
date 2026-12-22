"""Seeded fuzzing of the data-flow, graph, exposure, table, PE and report-v2 code paths.

The only exception any target may raise is :class:`ParseError` (or ``TypeError``
for a non-IL argument where documented).
"""

from __future__ import annotations

import json
import random
import time

from test_core_fuzz import _mutate
from test_core_misc import BASE, CODE_END, CODE_START, _image_with_scopes, _pe, _table, reader

from _perf import check_budget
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
from driver_triage.core.tables import read_ioctl_table, scan_ioctl_tables

SEED = 1234
ITERATIONS = 2000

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
    for _ in range(ITERATIONS):
        codes = [decode_ioctl(rng.getrandbits(32)) for _ in range(rng.randint(0, 6))]
        majors = {c.code: rng.sample([13, 14, 15], rng.randint(0, 2)) for c in codes}
        report = assess_risk(codes, {}, code_majors=majors, method_unchecked=rng.random() < 0.5,
                             runtime_routines=["MmMapIoSpace", "", "x"])
        assert 0 <= report.score <= 100


# ----------------------------------------------------- seeded mutations of valid inputs
# (bit flips, byte sets, truncation, insertion and inflated length fields: test_core_fuzz._mutate)


def test_fuzz_pe_header_mutations():
    rng = random.Random(SEED)
    seeds = [_pe(), _pe(machine=0x14C, magic=0x10B, subsystem=2, directories=2), _pe(optional_size=72),
             _pe(exception=(0x3000, 0xFFFFFFF0))]
    parsed = 0
    started = time.perf_counter()
    for _ in range(ITERATIONS):
        data = _mutate(rng, rng.choice(seeds))
        try:
            header = parse_pe_header(data)
        except ParseError:
            continue
        parsed += 1
        assert header.subsystem_name and 0 <= header.exception_size <= 0xFFFFFFFF
    assert parsed >= ITERATIONS // 5  # unlike random bytes, the mutants get past the MZ/PE checks
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)


def test_fuzz_scope_table_mutations():
    rng = random.Random(SEED)
    image = _image_with_scopes()
    found = 0
    started = time.perf_counter()
    for _ in range(ITERATIONS):
        start, end = rng.choice([(0x2000, 0x2600), (0x3000, 0x3000 + 6 * 12), (0x2000, 0x3000 + 6 * 12)])
        data = image[:start] + _mutate(rng, image[start:end]) + image[end:]
        size = rng.choice([6 * 12, 6 * 12, 12, 0, 7 * 12, 12 * rng.randrange(0, 300), rng.randrange(0, 4000)])
        try:
            scopes = parse_scope_tables(lambda rva, n: data[rva:rva + n], 0x3000, size,
                                        size_of_image=rng.choice([len(data), 0xFFFFFFFF, 0x1800]))
        except ParseError:
            continue
        for scope in scopes:
            assert scope.begin < scope.end
        found += bool(scopes)
    assert found >= ITERATIONS // 10
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)


def test_fuzz_ioctl_tables_with_duplicate_runs_and_a_call_budget():
    rng = random.Random(SEED)
    started = time.perf_counter()
    for _ in range(ITERATIONS):
        count = rng.randint(0, 24)
        codes = [rng.choice([0x222003, 0x9C402000 + 4 * rng.randrange(8), rng.getrandbits(32)]) for _ in range(count)]
        if codes and rng.random() < 0.3:
            codes = codes[:1] * rng.randint(2, 64)  # a run of one repeated code
        entries = [(code, rng.choice([0x140001000 + 0x10 * i, None, 0x10])) for i, code in enumerate(codes)]
        blob = _mutate(rng, _table(entries, stride=rng.choice([16, 24, 32])))
        calls = [0]

        def counting(address):
            calls[0] += 1
            return CODE_START <= address < CODE_END

        pointer_size = rng.choice([4, 8])
        for table in scan_ioctl_tables(blob, BASE, pointer_size, counting):
            codes_seen = [entry.code for entry in table.entries]
            assert len(codes_seen) >= 3 and len(set(codes_seen)) == len(codes_seen)
        assert calls[0] <= 64 * (len(blob) // 4 + 1)  # linear in the blob, also on duplicate runs
        try:
            table = read_ioctl_table(reader(blob), BASE, rng.choice([0, 8, 12, 16, 24]), rng.choice([0, 4, 8]), 8,
                                     counting)
        except ParseError:
            continue
        if table is not None:
            assert len({entry.code for entry in table.entries}) == len(table.entries)
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)


def test_fuzz_annotation_log_documents():
    rng = random.Random(SEED)
    valid = AnnotationLog(comments=((1, 2, "IOCTL x"),), highlights=((1, 2),),
                          tags=((1, 2, "Driver Triage", "address"),), renames=((3, "DispatchDeviceControl"),),
                          enums=((1, 2, 0x222003, 1),), function_comments=((3, "Driver Triage: role"),),
                          manual_comments=((4, 0, "IOCTL y"),)).to_json()
    values = [None, -1, 0, 1, 2, "x", [], {}, [[1]], [[1, 2, "x", "y", 5]], [[2 ** 64, 0, "x"]], True,
              [[1, 2, "x" * 5000]], [[1, 2, 3]], 1.5]
    accepted = 0
    started = time.perf_counter()
    for _ in range(ITERATIONS):
        if rng.random() < 0.5:  # mutated as text
            chars = list(valid)
            for _ in range(rng.randint(1, 4)):
                if not chars:
                    break
                pos = rng.randrange(len(chars))
                roll = rng.random()
                if roll < 0.45:
                    chars[pos] = rng.choice('{}[]",:0123456789-ntfalsrux \\')
                elif roll < 0.65:
                    del chars[pos:]
                else:
                    chars.insert(pos, rng.choice('[{"0,:'))
            candidate = "".join(chars)
            document = candidate.encode("utf-8") if rng.random() < 0.2 else candidate
        else:  # mutated as JSON
            data = json.loads(valid)
            data[rng.choice(list(data) + ["version", "unknown"])] = rng.choice(values)
            document = json.dumps(data)
        try:
            log = AnnotationLog.from_json(document)
        except ParseError:
            continue
        accepted += 1
        assert AnnotationLog.from_json(log.to_json()) == log
    assert accepted >= 50
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)


def test_fuzz_report_from_json_mb_scale_crafted_documents():
    rng = random.Random(SEED)
    pieces = ['\\"', "\\\\", '"', "[", "]", "{", "}", ":", ",", "a", "0", " ", "\\"]
    started = time.perf_counter()
    for _ in range(8):
        unit = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 8)))
        body = unit * max(1, rng.randint(100_000, 700_000) // len(unit))
        candidate = rng.choice(['"', '["', '{"a":"', ""]) + body + rng.choice(["", "\\", '"', '"]'])
        try:
            TriageReport.from_json(candidate)
        except ParseError:
            pass
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)
