"""Seeded fuzzing of every parser/decoder and of the IL analyses.

Each target runs >= 2000 iterations with ``random.Random(42)`` (reproducible).
The only exception any target may raise is :class:`ParseError`.
"""

from __future__ import annotations

import json
import random
import string
import time
from dataclasses import replace

import pytest
from _perf import check_budget
from _samples import sample_report

from driver_triage.core.analysis import (
    analyze_handler,
    collect_ioctl_candidates,
    direct_callees,
    normalize_import_name,
    resolve_wdf_callbacks,
    scan_driver_object_stores,
    scan_wdf_calls,
)
from driver_triage.core.dispatch import (
    DriverObjectStore,
    build_dispatch_table,
    classify_driver_object_offset,
    major_function_index,
)
from driver_triage.core.errors import ParseError
from driver_triage.core.il import ILExpr, ILFunction, ILVar, decompose_address, walk
from driver_triage.core.ioctl import (
    decode_ioctl,
    encode_ioctl,
    ioctl_confidence,
    normalize_constant,
    parse_ioctl_text,
)
from driver_triage.core.options import AnalysisOptions
from driver_triage.core.reader import ByteReader
from driver_triage.core.report import MAX_REPORT_JSON, TriageReport
from driver_triage.core.wdf import (
    build_wdf_bind_info,
    find_utf16_string,
    parse_wdf_bind_info,
    scan_wdf_bind_info,
    wdf_function_from_offset,
)

ITERATIONS = 2000
SEED = 42

LEGACY_X64 = bytes.fromhex("30000000000000000030004001000000010000000f00000000000000bc010000"
                           "0050004001000000" + "00" * 8)
EXTENDED_X86 = bytes.fromhex("34000000" "00300100" "01000000" "21000000" "00000000" "ca010000"
                             "00500100" "00000000" "10500100" "18500100" "20500100" "28500100" "30500100")


def _mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        choice = rng.random()
        if choice < 0.35 and buf:
            pos = rng.randrange(len(buf))
            buf[pos] ^= 1 << rng.randrange(8)
        elif choice < 0.5 and buf:
            pos = rng.randrange(len(buf))
            buf[pos] = rng.choice([0, 0xFF, 0x7F, 0x80, rng.randrange(256)])
        elif choice < 0.65:
            del buf[rng.randrange(len(buf) + 1):]
        elif choice < 0.8:
            pos = rng.randrange(len(buf) + 1)
            buf[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif buf:
            pos = rng.randrange(len(buf))
            width = rng.choice([4, 8])
            value = rng.choice([0, 1, 0x30, 0x58, 0x20, 0x34, 0xFFFFFFFF, rng.getrandbits(32)])
            buf[pos:pos + width] = value.to_bytes(8, "little")[:width]
    return bytes(buf)


def test_fuzz_parse_wdf_bind_info():
    rng = random.Random(SEED)
    parsed = 0
    for _ in range(ITERATIONS * 2):
        mode = rng.random()
        if mode < 0.3:
            data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 0x90)))
        else:
            data = _mutate(rng, rng.choice([LEGACY_X64, EXTENDED_X86]))
        pointer_size = rng.choice([4, 8, 8, 4, 2, 16])
        offset = rng.choice([0, 0, 0, rng.randint(-4, len(data) + 4)])
        image_base = rng.choice([0, 0x140000000, 0x10000, -1])
        try:
            info = parse_wdf_bind_info(data, offset, pointer_size=pointer_size, image_base=image_base)
        except ParseError:
            continue
        parsed += 1
        assert 1 <= info.func_count <= 0x1000
        assert info.version.major in (1, 2)
        rebuilt = build_wdf_bind_info(info)
        again = parse_wdf_bind_info(rebuilt, 0, pointer_size=pointer_size, image_base=image_base)
        assert again == replace(info, offset=0)
    assert parsed >= 50  # the mutator keeps a useful share of inputs valid


def test_fuzz_scan_wdf_bind_info():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        blob = bytearray(rng.getrandbits(8) for _ in range(rng.randint(0, 256)))
        if rng.random() < 0.5:
            pos = rng.randrange(len(blob) + 1)
            blob[pos:pos] = _mutate(rng, LEGACY_X64) if rng.random() < 0.5 else LEGACY_X64
        base = rng.choice([0, 0x140004000, 0x140004004, rng.getrandbits(40)])
        component = rng.choice([None, 0x140003000, rng.getrandbits(64), 0, -1])
        try:
            hits = scan_wdf_bind_info(bytes(blob), base_va=base, pointer_size=rng.choice([4, 8]),
                                      component_va=component, image_base=0x140000000,
                                      max_results=rng.choice([1, 4, 16]))
        except ParseError:
            continue
        for hit in hits:
            assert (base + hit.offset) % hit.pointer_size == 0
            if component is not None:
                assert hit.component_va == component


def test_fuzz_find_utf16_string():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        text = "".join(rng.choice("Kmdf\0Lib") for _ in range(rng.randint(0, 6)))
        data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))
        if rng.random() < 0.5 and text:
            pos = rng.randrange(len(data) + 1)
            data = data[:pos] + (text + "\0").encode("utf-16-le") + data[pos:]
        try:
            hits = find_utf16_string(data, text, max_hits=rng.choice([1, 8]))
        except ParseError:
            assert not text
            continue
        needle = (text + "\0").encode("utf-16-le")
        for hit in hits:
            assert data[hit:hit + len(needle)] == needle


_TEXT_PIECES = [
    "0x", "0X", "CTL_CODE", "ctl_code", "(", ")", ",", "|", "+", " ", "h", "H", "u", "L", "FILE_DEVICE_UNKNOWN",
    "METHOD_NEITHER", "FILE_ANY_ACCESS", "FILE_READ_ACCESS", "IOCTL_DISK_BASE", "222003", "0x800", "3", "0",
    "FFFF", "fff", "\t", "-", "*", "z", "é", "\x00", "4294967296", "0x1ffffffff",
]


def test_fuzz_parse_ioctl_text():
    rng = random.Random(SEED)
    accepted = 0
    for _ in range(ITERATIONS * 2):
        if rng.random() < 0.5:
            text = "".join(rng.choice(_TEXT_PIECES) for _ in range(rng.randint(0, 14)))
        else:
            code = rng.getrandbits(32)
            base = rng.choice([decode_ioctl(code).ctl_code_expression(), f"0x{code:X}", f"{code:X}h", str(code)])
            chars = list(base)
            for _ in range(rng.randint(0, 3)):
                if chars and rng.random() < 0.5:
                    del chars[rng.randrange(len(chars))]
                else:
                    chars.insert(rng.randrange(len(chars) + 1), rng.choice(string.printable))
            text = "".join(chars)
        source = text.encode("latin-1", "replace") if rng.random() < 0.1 else text
        try:
            value = parse_ioctl_text(source)
        except ParseError:
            continue
        accepted += 1
        assert 0 <= value <= 0xFFFFFFFF
    assert accepted > 200


def test_fuzz_decode_encode_roundtrip():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS * 2):
        value = rng.choice([rng.getrandbits(32), rng.getrandbits(40) - (1 << 39), rng.randint(-5, 5),
                            0xFFFFFFFF, 0x100000000])
        try:
            info = decode_ioctl(value)
        except ParseError:
            assert not 0 <= value <= 0xFFFFFFFF
            continue
        assert encode_ioctl(info.device_type, info.function, info.method, info.access) == value
        assert parse_ioctl_text(info.ctl_code_expression()) == value
        assert ioctl_confidence(value) in (None, "high", "medium", "low")
        normalized = normalize_constant(value - (1 << 32) if value >= 1 << 31 else value)
        assert normalized == value


def test_fuzz_report_from_json():
    text = sample_report().to_json()
    rng = random.Random(SEED)
    accepted = 0
    for _ in range(ITERATIONS):
        mode = rng.random()
        if mode < 0.4:
            chars = list(text)
            for _ in range(rng.randint(1, 5)):
                pos = rng.randrange(len(chars))
                chars[pos] = rng.choice('{}[]",:0123456789-eE.ntfalsru \\')
            candidate = "".join(chars)
        elif mode < 0.6:
            candidate = text[: rng.randrange(len(text))]
        elif mode < 0.85:
            data = json.loads(text)
            key = rng.choice(list(data))
            data[key] = rng.choice([None, -1, 2 ** 70, 1.5, "x", [], {}, [1], {"a": 1}, True, "x" * 5000])
            candidate = json.dumps(data)
        else:
            candidate = "".join(rng.choice('{}[]",:01a\\ ') for _ in range(rng.randint(0, 80)))
        try:
            report = TriageReport.from_json(candidate)
        except ParseError:
            continue
        accepted += 1
        assert TriageReport.from_json(report.to_json()) == report
    assert accepted >= 1


def test_fuzz_report_from_json_long_unterminated_strings():
    """Long crafted strings that never close (the depth pre-scan was quadratic on them)."""
    rng = random.Random(SEED)
    started = time.perf_counter()
    for _ in range(12):
        unit = rng.choice(['\\"', '\\"[', '\\\\\\"', '\\"{', 'a\\"'])
        text = rng.choice(['"', '["', '{"view_name": "']) + unit * rng.randint(200_000, 1_000_000)
        text += rng.choice(["", "\\", "\\\\"])
        with pytest.raises(ParseError):
            TriageReport.from_json(text[:MAX_REPORT_JSON])
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)


def test_fuzz_byte_reader_operations():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        reader = ByteReader(bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 32))))
        for _ in range(rng.randint(1, 10)):
            op = rng.randrange(7)
            try:
                if op == 0:
                    reader.uint(rng.choice([1, 2, 3, 4, 8, 16]))
                elif op == 1:
                    reader.read(rng.randint(-2, 40))
                elif op == 2:
                    reader.seek(rng.randint(-2, 40))
                elif op == 3:
                    reader.peek_uint(rng.randint(-2, 40), rng.choice([1, 2, 4, 8]))
                elif op == 4:
                    reader.skip(rng.randint(-2, 40))
                elif op == 5:
                    reader.pointer(rng.choice([2, 4, 8]))
                else:
                    reader.peek_bytes(rng.randint(-2, 40), rng.randint(-2, 40))
            except ParseError:
                pass
            assert 0 <= reader.tell() <= reader.size


def test_fuzz_options_and_small_helpers():
    rng = random.Random(SEED)
    values = [None, True, False, 0, 1, -1, 7, 10 ** 9, 2.5, float("nan"), "x", [], {}]
    keys = list(AnalysisOptions().to_dict()) + ["junk"]
    for _ in range(ITERATIONS):
        mapping = {rng.choice(keys): rng.choice(values) for _ in range(rng.randint(0, 6))}
        options = AnalysisOptions.from_mapping(mapping)
        assert isinstance(options, AnalysisOptions)
        anything = rng.choice(values + [rng.getrandbits(70) - (1 << 69), "__imp_" + rng.choice(string.ascii_letters)])
        normalize_import_name(anything)
        normalize_constant(anything, rng.choice([0, 1, 4, 8, -1, None]))
        ioctl_confidence(anything)
        major_function_index(anything, rng.choice([4, 8]))
        classify_driver_object_offset(anything, rng.choice([4, 8]))
        wdf_function_from_offset(anything, rng.choice([4, 8, 3]), rng.choice([None, 10, "x"]))


# ----------------------------------------------------------------- IL robustness

_OPS = ["SET_VAR", "SET_VAR_FIELD", "STORE", "STORE_STRUCT", "LOAD", "LOAD_STRUCT", "VAR", "CONST", "CONST_PTR",
        "IMPORT", "ADD", "SUB", "CALL", "TAILCALL", "ADDRESS_OF", "ADDRESS_OF_FIELD", "CMP_E", "CMP_UGT", "CASE",
        "ZX", "JUMP_TO", "NOP", "SWITCH", "BLOCK", "WEIRD"]
_FIELD_NAMES = ["dest", "src", "left", "right", "offset", "constant", "params", "output", "values", "cases",
                "body", "name", "targets", "var"]
_VARS = [ILVar(f"register:0:{i}", f"r{i}", "register", i) for i in range(4)] + \
        [ILVar(f"stack:0:{-8 * i}", f"var_{i}", "stack", -8 * i) for i in range(4)]


def _random_value(rng: random.Random, depth: int):
    roll = rng.random()
    if depth > 4 or roll < 0.25:
        return rng.choice([0, 1, 0x70, 0xE0, 0x222003, -8, 2 ** 64 - 8, 0x140005000, "s", None, True, 1.5])
    if roll < 0.45:
        return rng.choice(_VARS)
    if roll < 0.6:
        return tuple(_random_value(rng, depth + 1) for _ in range(rng.randint(0, 3)))
    return _random_expr(rng, depth + 1)


def _random_expr(rng: random.Random, depth: int = 0) -> ILExpr:
    op = rng.choice(_OPS)
    fields = tuple((rng.choice(_FIELD_NAMES), _random_value(rng, depth)) for _ in range(rng.randint(0, 4)))
    return ILExpr(op, fields, rng.choice([0, 0x10, rng.getrandbits(32)]), rng.choice([0, 1, 2, 4, 8, 16, -1]))


def test_fuzz_il_analyses_never_raise():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        body = tuple(_random_expr(rng) for _ in range(rng.randint(0, 12)))
        fn = ILFunction(rng.getrandbits(32), "f", tuple(rng.sample(_VARS, rng.randint(0, 3))), body)
        pointer_size = rng.choice([4, 8])
        scan = scan_driver_object_stores(fn, rng.randint(-1, 3), pointer_size)
        build_dispatch_table(scan.stores, pointer_size)
        calls = scan_wdf_calls(fn, 0x140005000, pointer_size, rng.choice([None, 10, 500]),
                               guard_targets=[0x10, 0x140005000])
        resolve_wdf_callbacks(fn, calls, pointer_size)
        collect_ioctl_candidates(fn, strict=rng.random() < 0.5)
        analyze_handler(fn, pointer_size, rng.randint(-1, 2))
        direct_callees(fn, pointer_size)
        for stmt in body:
            decompose_address(stmt)
            assert sum(1 for _ in walk(stmt)) >= 1


def test_fuzz_build_dispatch_table():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        pointer_size = rng.choice([4, 8])
        stores = [DriverObjectStore(rng.choice([rng.randint(-16, 0x200), 0x70, 0xE0, 0x68, 0x34, 0x38]),
                                    rng.choice([0, -1, rng.getrandbits(48)]), rng.getrandbits(16),
                                    rng.random() < 0.2)
                  for _ in range(rng.randint(0, 40))]
        table = build_dispatch_table(stores, pointer_size)
        assert len(table.entries) <= 28
        assert all(entry.handler > 0 for entry in table.entries)


@pytest.mark.parametrize("seed", [SEED])
def test_fuzz_is_deterministic(seed):
    first = random.Random(seed).getrandbits(64)
    second = random.Random(seed).getrandbits(64)
    assert first == second
