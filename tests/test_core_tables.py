"""core.tables: the data-table scan stays linear on hostile data and can be cancelled."""

from __future__ import annotations

import struct
import time

import pytest

from _perf import check_budget
from driver_triage.core.tables import scan_ioctl_tables

BASE = 0x140004000
HANDLER = 0x140001000


class _Cancelled(Exception):
    pass


def _entries(codes, stride=16, handler=HANDLER):
    blob = bytearray()
    for index, code in enumerate(codes):
        entry = bytearray(stride)
        entry[0:4] = code.to_bytes(4, "little")
        entry[8:16] = (handler + 0x10 * index).to_bytes(8, "little")
        blob += entry
    return bytes(blob)


def test_duplicate_code_runs_are_linear():
    blob = struct.pack("<IIQ", 0x222003, 0, HANDLER) * (1 << 16)  # 1 MiB of one repeated entry
    entries = len(blob) // 16
    calls = [0]

    def free(address):  # every pointer is "code": the worst case for the walk
        calls[0] += 1
        return True

    started = time.perf_counter()
    assert scan_ioctl_tables(blob, BASE, 8, free) == []
    assert calls[0] <= 10 * entries  # each position walks fewer than min_run entries per (stride, slot)
    calls[0] = 0

    def exact(address):
        calls[0] += 1
        return address == HANDLER

    assert scan_ioctl_tables(blob, BASE, 8, exact) == []
    assert calls[0] <= 16 * entries
    check_budget(started)  # algorithmic bound, opt-in (DRIVER_TRIAGE_PERF)


def test_a_repeated_code_ends_the_table():
    a, b, c = 0x222003, 0x222007, 0x22200B
    blob = _entries([a, b, c, a]) + bytes(64)
    (table,) = scan_ioctl_tables(blob, BASE, 8, lambda address: HANDLER <= address < HANDLER + 0x1000)
    assert table.base == BASE and table.stride == 16 and table.code_offset == 0
    assert [e.code for e in table.entries] == [a, b, c]
    assert [e.handler for e in table.entries] == [HANDLER, HANDLER + 0x10, HANDLER + 0x20]
    unique = _entries([0x9C402000 + 4 * i for i in range(20)]) + bytes(64)  # a plain table is still found whole
    (table,) = scan_ioctl_tables(unique, BASE, 8, lambda address: HANDLER <= address < HANDLER + 0x1000)
    assert len(table.entries) == 20


def test_check_is_polled_and_can_cancel():
    blob = bytes(64 * 1024)  # 16384 positions
    polls = [0]

    def count():
        polls[0] += 1

    assert scan_ioctl_tables(blob, BASE, 8, lambda address: True, check=count) == []
    assert polls[0] == 4  # every 4096 positions

    def cancel():
        raise _Cancelled()

    with pytest.raises(_Cancelled):
        scan_ioctl_tables(struct.pack("<IIQ", 0x222003, 0, HANDLER) * 4096, BASE, 8, lambda address: True,
                          check=cancel)
    # positional callers (the orchestrator adapter) are unaffected
    assert scan_ioctl_tables(blob, BASE, 8, lambda address: True, min_run=3, max_tables=4) == []
