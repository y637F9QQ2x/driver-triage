"""Minimal, bounds-checked PE header and x64 exception-data parsing.

Only what the triage needs: the optional-header subsystem (``NATIVE`` marks a
kernel-mode image), the machine and the exception directory, and the
``__C_specific_handler`` scope tables that describe ``__try``/``__except`` ranges
(used to check that ``ProbeForRead``/``ProbeForWrite`` run inside a handler).
Every malformed input raises :class:`ParseError`.
"""

from __future__ import annotations

import bisect
import itertools
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Sequence, Set, Tuple

from .errors import ParseError
from .reader import ByteReader, check_int

__all__ = [
    "PeHeader", "parse_pe_header", "SUBSYSTEM_NATIVE", "SUBSYSTEM_NAMES", "MACHINE_NAMES", "ScopeRange",
    "parse_scope_tables", "in_except_scope", "MAX_RUNTIME_FUNCTIONS", "ScopeScan", "scan_scope_tables",
]

SUBSYSTEM_NATIVE = 1
SUBSYSTEM_NAMES = {0: "UNKNOWN", 1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 9: "WINDOWS_CE_GUI",
                   10: "EFI_APPLICATION", 11: "EFI_BOOT_SERVICE_DRIVER", 12: "EFI_RUNTIME_DRIVER", 14: "XBOX",
                   16: "WINDOWS_BOOT_APPLICATION"}
MACHINE_NAMES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C4: "ARMNT"}
MAX_RUNTIME_FUNCTIONS = 200_000
_UNW_FLAG_EHANDLER = 1
_UNW_FLAG_UHANDLER = 2
_UNW_FLAG_CHAININFO = 4
_MAX_SCOPES = 256
#: Longest chain of chained unwind entries followed to the primary entry.
_MAX_CHAIN = 32


@dataclass(frozen=True)
class PeHeader:
    machine: int
    subsystem: int
    pe32_plus: bool
    size_of_image: int
    exception_rva: int = 0
    exception_size: int = 0

    @property
    def is_native(self) -> bool:
        return self.subsystem == SUBSYSTEM_NATIVE

    @property
    def subsystem_name(self) -> str:
        return SUBSYSTEM_NAMES.get(self.subsystem, f"0x{self.subsystem:x}")


def parse_pe_header(data: bytes) -> PeHeader:
    """Parse the DOS, COFF and optional headers at the start of ``data``."""
    reader = ByteReader(data)
    if reader.peek_bytes(0, 2) != b"MZ":
        raise ParseError("missing MZ signature")
    pe_offset = reader.peek_uint(0x3C, 4)
    if pe_offset > 0x10000:
        raise ParseError("implausible e_lfanew", 0x3C)
    if reader.peek_bytes(pe_offset, 4) != b"PE\0\0":
        raise ParseError("missing PE signature", pe_offset)
    machine = reader.peek_uint(pe_offset + 4, 2)
    optional_size = reader.peek_uint(pe_offset + 20, 2)
    optional = pe_offset + 24
    magic = reader.peek_uint(optional, 2)
    if magic not in (0x10B, 0x20B):
        raise ParseError(f"unknown optional header magic 0x{magic:x}", optional)
    pe32_plus = magic == 0x20B
    if optional_size < 70:
        raise ParseError("optional header too small", optional)
    subsystem = reader.peek_uint(optional + 68, 2)
    size_of_image = reader.peek_uint(optional + 56, 4)
    directories = optional + (112 if pe32_plus else 96)
    count_offset = optional + (108 if pe32_plus else 92)
    exception_rva = exception_size = 0
    if optional_size >= (directories - optional) + 4 * 8:
        count = reader.peek_uint(count_offset, 4)
        if count > 3:
            exception_rva = reader.peek_uint(directories + 3 * 8, 4)
            exception_size = reader.peek_uint(directories + 3 * 8 + 4, 4)
    return PeHeader(machine, subsystem, pe32_plus, size_of_image, exception_rva, exception_size)


@dataclass(frozen=True)
class ScopeRange:
    """One ``__C_specific_handler`` scope record (RVAs)."""

    begin: int
    end: int
    handler: int
    jump_target: int

    @property
    def is_except(self) -> bool:
        """``__except`` block (``__finally`` blocks have no jump target)."""
        return self.jump_target != 0


ReadRva = Callable[[int, int], bytes]


@dataclass(frozen=True)
class ScopeScan:
    """Result of :func:`scan_scope_tables`.

    ``unknown`` lists the ``(begin, end)`` RVA ranges of functions whose scope records
    could not be read (an unreadable unwind chain or ``UNWIND_INFO``) or were not read
    because the scan reached :data:`MAX_RUNTIME_FUNCTIONS` scopes; an address in one of
    them may or may not be guarded.  ``skipped`` counts those functions or fragments and
    ``capped`` tells that the scan stopped at the cap.
    """

    scopes: Tuple[ScopeRange, ...] = ()
    unknown: Tuple[Tuple[int, int], ...] = ()
    skipped: int = 0
    capped: bool = False
    _begins: Tuple[int, ...] = field(default=(), init=False, repr=False, compare=False)
    _reach: Tuple[int, ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        ranges = sorted(self.unknown)
        object.__setattr__(self, "_begins", tuple(begin for begin, _ in ranges))
        object.__setattr__(self, "_reach", tuple(itertools.accumulate((end for _, end in ranges), max)))

    def is_unknown(self, rva: int) -> bool:
        """``True`` when ``rva`` lies in a function whose scopes are unknown (O(log n))."""
        i = bisect.bisect_right(self._begins, rva) - 1
        return i >= 0 and self._reach[i] > rva


def _read(read: ReadRva, rva: int, length: int) -> ByteReader:
    try:
        data = read(rva, length)
    except Exception:  # the caller's reader failed: treat like truncated data
        raise ParseError("unreadable exception data", rva) from None
    if not isinstance(data, (bytes, bytearray)) or len(data) < length:
        raise ParseError("truncated exception data", rva)
    return ByteReader(bytes(data))


def parse_scope_tables(read: ReadRva, exception_rva: int, exception_size: int,
                       *, size_of_image: int = 0xFFFFFFFF) -> Tuple[ScopeRange, ...]:
    """``__try`` ranges of every x64 function that uses a C-specific handler (the
    ``scopes`` of :func:`scan_scope_tables`, which also says which functions are unknown)."""
    return scan_scope_tables(read, exception_rva, exception_size, size_of_image=size_of_image).scopes


def scan_scope_tables(read: ReadRva, exception_rva: int, exception_size: int,
                      *, size_of_image: int = 0xFFFFFFFF) -> ScopeScan:
    """``__try`` ranges of every x64 function that uses a C-specific handler.

    ``read(rva, length)`` returns image bytes.  A function split into several
    fragments (hot/cold splitting, shrink-wrapping) has one primary
    ``RUNTIME_FUNCTION`` that owns the handler and its scope table, and secondary
    entries whose ``UNWIND_INFO`` has ``UNW_FLAG_CHAININFO`` (or whose unwind
    address has bit 0 set and points at another ``RUNTIME_FUNCTION``); the
    exception dispatcher follows such chains to the primary entry.  Chains are
    followed here too, and a scope may lie in any fragment of its function.
    Unwind data whose language-specific part does not look like a scope table
    (count 1-256, every range inside one fragment of the function, begin < end)
    is ignored, so ``_GSHandlerCheck`` data and other handlers do not produce
    bogus ranges.  Functions whose scope data cannot be read are listed in
    :attr:`ScopeScan.unknown` rather than dropped without trace.
    """
    check_int(exception_rva, "exception_rva", 0, 0xFFFFFFFF)
    check_int(exception_size, "exception_size", 0, MAX_RUNTIME_FUNCTIONS * 12)
    if exception_size % 12:
        raise ParseError("exception directory size is not a multiple of 12")
    if not exception_size:
        return ScopeScan()
    table = _read(read, exception_rva, exception_size)
    unknown: List[Tuple[int, int]] = []
    skipped = 0
    # primary unwind RVA -> (primary range, every fragment range of that function)
    functions: Dict[int, Tuple[Tuple[int, int], List[Tuple[int, int]]]] = {}
    # the same fragments as sets, so many entries sharing one UNWIND_INFO stay linear
    seen_fragments: Dict[int, Set[Tuple[int, int]]] = {}
    for index in range(exception_size // 12):
        begin = table.peek_uint(index * 12, 4)
        end = table.peek_uint(index * 12 + 4, 4)
        unwind = table.peek_uint(index * 12 + 8, 4)
        if not _valid_entry(begin, end, unwind, size_of_image):
            continue
        try:
            primary_begin, primary_end, primary_unwind = _primary_entry(read, begin, end, unwind, size_of_image)
        except ParseError:
            unknown.append((begin, end))  # its function, and so its scopes, cannot be identified
            skipped += 1
            continue
        entry = functions.setdefault(primary_unwind, ((primary_begin, primary_end), [(primary_begin, primary_end)]))
        known = seen_fragments.setdefault(primary_unwind, {(primary_begin, primary_end)})
        if (begin, end) not in known:
            known.add((begin, end))
            entry[1].append((begin, end))
    scopes: List[ScopeRange] = []
    capped = False
    order = sorted(functions)
    for position, primary_unwind in enumerate(order):
        _, ranges = functions[primary_unwind]
        try:
            scopes.extend(_scopes_of(read, ranges, primary_unwind, size_of_image))
        except ParseError:
            unknown.extend(ranges)
            skipped += 1
            continue
        if len(scopes) > MAX_RUNTIME_FUNCTIONS:
            capped = True
            for rest in order[position + 1:]:  # not read: their scopes are unknown
                unknown.extend(functions[rest][1])
                skipped += 1
            break
    return ScopeScan(tuple(scopes), tuple(sorted(unknown)), skipped, capped)


def _valid_entry(begin: int, end: int, unwind: int, size_of_image: int) -> bool:
    return begin < end <= size_of_image and 0 < unwind < size_of_image


def _primary_entry(read: ReadRva, begin: int, end: int, unwind: int, size_of_image: int) -> Tuple[int, int, int]:
    """Follow chained/indirect unwind entries to ``(begin, end, unwind)`` of the primary entry."""
    for _ in range(_MAX_CHAIN):
        if unwind & 1:  # the unwind address designates another RUNTIME_FUNCTION
            entry = _read(read, unwind & ~1, 12)
        else:
            head = _read(read, unwind, 4)
            if not head.peek_uint(0, 1) >> 3 & _UNW_FLAG_CHAININFO:
                return begin, end, unwind
            codes = head.peek_uint(2, 1)
            entry = _read(read, unwind + 4 + 2 * (codes + (codes & 1)), 12)
        begin, end, unwind = entry.peek_uint(0, 4), entry.peek_uint(4, 4), entry.peek_uint(8, 4)
        if not _valid_entry(begin, end, unwind, size_of_image):
            raise ParseError("invalid chained unwind entry", unwind)
    raise ParseError("unwind chain too long", unwind)


def _scopes_of(read: ReadRva, ranges: Sequence[Tuple[int, int]], unwind: int, size_of_image: int
               ) -> List[ScopeRange]:
    """Scope records of the primary ``UNWIND_INFO`` at ``unwind``; ``ranges`` are the
    function's fragments (the primary range first)."""
    head = _read(read, unwind, 4)
    flags = head.peek_uint(0, 1) >> 3
    codes = head.peek_uint(2, 1)
    if flags & _UNW_FLAG_CHAININFO or not flags & (_UNW_FLAG_EHANDLER | _UNW_FLAG_UHANDLER):
        return []
    handler_offset = 4 + 2 * (codes + (codes & 1))
    info = _read(read, unwind, handler_offset + 8)
    count = info.peek_uint(handler_offset + 4, 4)
    if not 1 <= count <= _MAX_SCOPES:
        return []
    records = _read(read, unwind + handler_offset + 8, count * 16)
    # containment test in O(log n): the furthest end among the fragments that begin at or
    # before ``first`` decides (equivalent to any(begin <= first and last <= end)).
    order = sorted(ranges)
    begins = [begin for begin, _ in order]
    reach = list(itertools.accumulate((end for _, end in order), max))

    def inside(first: int, last: int) -> bool:
        i = bisect.bisect_right(begins, first) - 1
        return i >= 0 and reach[i] >= last

    result: List[ScopeRange] = []
    for i in range(count):
        scope_begin, scope_end, handler, target = (records.peek_uint(i * 16 + k, 4) for k in (0, 4, 8, 12))
        if not scope_begin < scope_end or not inside(scope_begin, scope_end):
            return []  # not a scope table
        if target and not inside(target, target + 1):
            return []
        if handler > 1 and handler >= size_of_image:
            return []
        result.append(ScopeRange(scope_begin, scope_end, handler, target))
    return result


def in_except_scope(rva: int, scopes: Sequence[ScopeRange]) -> bool:
    """``True`` when ``rva`` lies inside an ``__except``-guarded range."""
    return any(scope.is_except and scope.begin <= rva < scope.end for scope in scopes)
