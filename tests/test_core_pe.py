"""core.pe: x64 scope tables stay linear when many RUNTIME_FUNCTIONs share one UNWIND_INFO."""

from __future__ import annotations

import random
import time

from _perf import check_budget
from driver_triage.core.pe import MAX_RUNTIME_FUNCTIONS, ScopeRange, parse_scope_tables

TABLE_RVA = 0x500000
UNWIND_RVA = 0x400000
IMAGE_SIZE = 0x800000


def _u32(*values):
    return b"".join(v.to_bytes(4, "little") for v in values)


def _image(fragments, scopes):
    """``read(rva, n)`` over a RUNTIME_FUNCTION table whose entries all use one
    ``UNWIND_INFO`` (version 1, ``UNW_FLAG_EHANDLER``, no unwind codes) with ``scopes``."""
    table = b"".join(_u32(begin, end, UNWIND_RVA) for begin, end in fragments)
    unwind = bytes([1 | (1 << 3), 0, 0, 0]) + _u32(0x1F00, len(scopes)) + b"".join(_u32(*s) for s in scopes)
    segments = ((TABLE_RVA, table), (UNWIND_RVA, unwind))

    def read(rva, length):
        for base, data in segments:
            if base <= rva and rva + length <= base + len(data):
                return data[rva - base:rva - base + length]
        return b""

    return read, len(table)


def test_many_entries_sharing_one_unwind_info_parse_in_linear_time():
    count = MAX_RUNTIME_FUNCTIONS
    fragments = [(0x1000 + 0x10 * i, 0x1010 + 0x10 * i) for i in range(count)]
    last_begin, last_end = fragments[-1]
    scope = (last_begin + 2, last_end - 8, 1, last_end - 6)  # an __except lying in the last fragment
    read, size = _image(fragments, [scope])
    started = time.perf_counter()
    scopes = parse_scope_tables(read, TABLE_RVA, size, size_of_image=IMAGE_SIZE)
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)
    assert scopes == (ScopeRange(*scope),) and scopes[0].is_except
    duplicated = fragments[:1000] * 3  # repeated fragments are kept once
    read, size = _image(duplicated, [(0x1002, 0x1008, 1, 0x100A)])
    expected = (ScopeRange(0x1002, 0x1008, 1, 0x100A),)
    assert parse_scope_tables(read, TABLE_RVA, size, size_of_image=IMAGE_SIZE) == expected


def _expected(fragments, scope):
    """The containment rule written as the plain any() it replaces."""
    begin, end, handler, target = scope

    def inside(first, last):
        return any(b <= first and last <= e for b, e in fragments)

    if not begin < end or not inside(begin, end) or (target and not inside(target, target + 1)):
        return ()
    return (ScopeRange(*scope),)


def test_bisect_containment_matches_the_linear_rule():
    rng = random.Random(1234)
    for _ in range(2000):
        fragments = []
        for _ in range(rng.randint(1, 12)):
            begin = rng.randrange(0x1000, 0x1400)
            fragments.append((begin, begin + rng.randint(1, 0x80)))
        begin = rng.randrange(0x0FF0, 0x1480)
        scope = (begin, begin + rng.randint(-2, 0x60), 1, rng.choice([0, rng.randrange(0x0FF0, 0x1480)]))
        if scope[1] <= 0:
            continue
        read, size = _image(fragments, [scope])
        assert parse_scope_tables(read, TABLE_RVA, size, size_of_image=IMAGE_SIZE) == \
            _expected(sorted(set(fragments)), scope), (fragments, scope)
