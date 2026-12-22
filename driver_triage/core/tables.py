"""Data-table IOCTL dispatch: ``{ULONG Code; PFN Handler; ...}`` arrays scanned by a loop.

:func:`read_ioctl_table` reads the table a handler compares against
(:class:`.flow.TableRef`); :func:`scan_ioctl_tables` finds such tables in a
read-only data blob when no comparison could be followed.  Both take plain
callables for memory access and for "is this a code address", so they stay
independent of Binary Ninja.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Set, Tuple

from .errors import ParseError
from .ioctl import CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, ioctl_confidence, is_known_ioctl
from .reader import as_bytes, check_int

__all__ = ["TableEntry", "IoctlTable", "TableScan", "read_ioctl_table", "scan_ioctl_tables", "infer_stride",
           "MAX_TABLE_ENTRIES", "MIN_SCAN_RUN"]

MAX_TABLE_ENTRIES = 512
MIN_SCAN_RUN = 3
_MAX_STRIDE = 0x100
_MAX_SCAN_BYTES = 8 * 1024 * 1024
#: :func:`scan_ioctl_tables` polls its ``check`` callback every this many 4-byte positions.
_CHECK_INTERVAL = 4096

ReadFn = Callable[[int, int], bytes]
IsCodeFn = Callable[[int], bool]


@dataclass(frozen=True)
class TableEntry:
    code: int
    address: int  # address of the entry's code field
    handler: Optional[int] = None


@dataclass(frozen=True)
class IoctlTable:
    base: int
    stride: int
    code_offset: int
    entries: Tuple[TableEntry, ...]
    #: ``True`` when the walk stopped at the entry cap or on a failed or short read rather
    #: than at a terminator, so the table holds at least ``len(entries)`` entries
    truncated: bool = False


class TableScan(list):
    """The tables :func:`scan_ioctl_tables` found.  ``capped`` is ``True`` when the scan
    stopped at ``max_tables`` before the end of the data, so there are at least ``len()`` tables."""

    capped: bool = False


def _u32(data: bytes, offset: int) -> Optional[int]:
    if offset < 0 or offset + 4 > len(data):
        return None
    return int.from_bytes(data[offset:offset + 4], "little")


def _pointer(data: bytes, offset: int, size: int) -> Optional[int]:
    if offset < 0 or offset + size > len(data):
        return None
    return int.from_bytes(data[offset:offset + size], "little")


def _plausible(code: Optional[int], strict: bool, corroborated: bool = False) -> bool:
    """IOCTL filter for table entries.  Documented codes with a low-confidence shape
    pass the strict filter only for a table the handler compares ``IoControlCode``
    against (``corroborated``), never for tables found by scanning data."""
    if code is None:
        return False
    confidence = ioctl_confidence(code)
    if confidence is None:
        return False
    return (not strict or confidence in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM)
            or (corroborated and is_known_ioctl(code)))


def infer_stride(data: bytes, code_offset: int, pointer_size: int) -> int:
    """Smallest stride (multiple of 4, up to 0x100) at which the next two entries hold
    plausible codes of the same device type; ``0`` when none fits.  ``data`` is a
    table the handler compares ``IoControlCode`` against."""
    first = _u32(data, code_offset)
    if not _plausible(first, True, True):
        return 0
    for stride in range(max(8, pointer_size), _MAX_STRIDE + 1, 4):
        second, third = _u32(data, code_offset + stride), _u32(data, code_offset + 2 * stride)
        if _plausible(second, True, True) and (_plausible(third, True, True) or third == 0):
            if (second >> 16) == (first >> 16) and second != first:  # type: ignore[operator]
                return stride
    return 0


def _entry_handler(data: bytes, entry_offset: int, stride: int, code_offset: int, pointer_size: int,
                   is_code: IsCodeFn) -> Optional[int]:
    for field in range(0, stride - pointer_size + 1, pointer_size):
        if field <= code_offset < field + pointer_size:
            continue
        value = _pointer(data, entry_offset + field, pointer_size)
        if value:
            try:
                if is_code(value):
                    return value
            except Exception:  # caller-supplied predicate
                continue
    return None


def read_ioctl_table(
    read: ReadFn,
    base: int,
    stride: int,
    code_offset: int,
    pointer_size: int,
    is_code: IsCodeFn,
    *,
    max_entries: int = MAX_TABLE_ENTRIES,
) -> Optional[IoctlTable]:
    """Read the table at ``base`` (entry start) until an implausible code or a
    zero/``0xFFFFFFFF`` terminator.  ``stride`` 0 means "infer it".  Returns
    ``None`` when not even one entry is plausible.  Raises :class:`ParseError`
    only for invalid arguments."""
    check_int(base, "base", 0, (1 << 64) - 1)
    check_int(stride, "stride", 0, _MAX_STRIDE)
    check_int(code_offset, "code_offset", 0, _MAX_STRIDE - 4)
    check_int(max_entries, "max_entries", 1, 4096)
    if pointer_size not in (4, 8) or isinstance(pointer_size, bool):
        raise ParseError(f"unsupported pointer size {pointer_size!r}")
    span = (stride or _MAX_STRIDE) * min(max_entries, 64) + _MAX_STRIDE
    try:
        data = as_bytes(read(base, span))
    except ParseError:
        return None
    except Exception:  # the reader belongs to the caller
        return None
    if not stride:
        stride = infer_stride(data, code_offset, pointer_size)
        if not stride:
            first = _u32(data, code_offset)
            if not _plausible(first, False):
                return None
            return IoctlTable(base, 0, code_offset, (TableEntry(first, base + code_offset,  # type: ignore[arg-type]
                                                                  None),))
    if code_offset + 4 > stride:
        return None
    entries: List[TableEntry] = []
    seen = set()
    index = 0
    truncated = True  # cleared when a terminator (or an implausible or repeated code) ends the table
    while index < max_entries:
        entry_offset = index * stride
        if entry_offset + stride > len(data):
            try:
                data = as_bytes(read(base, entry_offset + stride * 64))
            except Exception:
                break
            if entry_offset + stride > len(data):
                break
        code = _u32(data, entry_offset + code_offset)
        if code in (None, 0, 0xFFFFFFFF) or not _plausible(code, False) or code in seen:
            truncated = False
            break
        seen.add(code)
        handler = _entry_handler(data, entry_offset, stride, code_offset, pointer_size, is_code)
        entries.append(TableEntry(code, base + entry_offset + code_offset, handler))  # type: ignore[arg-type]
        index += 1
    if not entries:
        return None
    return IoctlTable(base, stride, code_offset, tuple(entries), truncated)


def scan_ioctl_tables(
    data: bytes,
    base_va: int,
    pointer_size: int,
    is_code: IsCodeFn,
    *,
    min_run: int = MIN_SCAN_RUN,
    max_tables: int = 16,
    check: Optional[Callable[[], None]] = None,
) -> TableScan:
    """Find runs of at least ``min_run`` strict-plausible codes of one device type
    at a fixed stride, each entry also holding a pointer for which ``is_code`` is true.

    Strides of two to four pointers are tried with the code in any pointer slot.  A
    repeated code ends a table (as in :func:`read_ioctl_table`).  ``check`` is called
    every :data:`_CHECK_INTERVAL` positions and may raise to cancel the scan.  The result's
    ``capped`` flag is set when the scan stopped at ``max_tables``.
    """
    blob = as_bytes(data, max_size=_MAX_SCAN_BYTES)
    check_int(base_va, "base_va", 0, (1 << 64) - 1)
    check_int(min_run, "min_run", 2, 64)
    if pointer_size not in (4, 8) or isinstance(pointer_size, bool):
        raise ParseError(f"unsupported pointer size {pointer_size!r}")
    tables: Dict[int, IoctlTable] = {}
    covered = set()
    strides = (2 * pointer_size, 3 * pointer_size, 4 * pointer_size)
    capped = False
    for index, position in enumerate(range(0, len(blob) - 3, 4)):
        if check is not None and not index % _CHECK_INTERVAL:
            check()
        if len(tables) >= max_tables:
            capped = True
            break
        if position in covered:
            continue
        code = _u32(blob, position)
        if not _plausible(code, True) or code in (0, 0xFFFFFFFF):
            continue
        table = _table_at(blob, base_va, position, strides, pointer_size, is_code, min_run)
        if table is not None:
            tables[table.base] = table
            covered.update(entry.address - base_va for entry in table.entries)
            if table.truncated:  # the rest of a run past the entry cap belongs to this table, not a new one
                covered.update(_run_rest(blob, base_va, table, pointer_size, is_code))
    result = TableScan(tables[key] for key in sorted(tables))
    result.capped = capped
    return result


def _run_rest(blob: bytes, base_va: int, table: IoctlTable, pointer_size: int, is_code: IsCodeFn) -> Set[int]:
    """Code positions of the entries that continue ``table``'s run after the entry cap
    (same stride, code slot and device type, no repeated code, each with a handler)."""
    positions: Set[int] = set()
    seen = {entry.code for entry in table.entries}
    device = table.entries[0].code >> 16
    offset = table.base - base_va + len(table.entries) * table.stride
    while True:
        value = _u32(blob, offset + table.code_offset)
        if value is None or not _plausible(value, True) or value in seen or value >> 16 != device:
            break
        if _entry_handler(blob, offset, table.stride, table.code_offset, pointer_size, is_code) is None:
            break
        seen.add(value)
        positions.add(offset + table.code_offset)
        offset += table.stride
    return positions


def _table_at(blob: bytes, base_va: int, position: int, strides: Tuple[int, ...], pointer_size: int,
              is_code: IsCodeFn, min_run: int) -> Optional[IoctlTable]:
    for stride in strides:
        for code_offset in range(0, stride, pointer_size):
            entry_start = position - code_offset
            if entry_start < 0 or (base_va + entry_start) % pointer_size:
                continue
            entries: List[TableEntry] = []
            # A repeated code ends the table (as in read_ioctl_table), so a walk that reaches
            # ``min_run`` always succeeds and is marked covered; a failing walk costs fewer than
            # ``min_run`` entries and the scan stays linear on runs of identical codes.
            seen: Set[int] = set()
            while len(entries) < MAX_TABLE_ENTRIES:
                offset = entry_start + len(entries) * stride
                value = _u32(blob, offset + code_offset)
                if value is None or not _plausible(value, True) or value in seen:
                    break
                if entries and value >> 16 != entries[0].code >> 16:
                    break
                handler = _entry_handler(blob, offset, stride, code_offset, pointer_size, is_code)
                if handler is None:
                    break
                seen.add(value)
                entries.append(TableEntry(value, base_va + offset + code_offset, handler))
            if len(entries) >= min_run:
                return IoctlTable(base_va + entry_start, stride, code_offset, tuple(entries),
                                  len(entries) >= MAX_TABLE_ENTRIES)
    return None
