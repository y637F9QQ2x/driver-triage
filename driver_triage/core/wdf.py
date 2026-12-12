"""Kernel-Mode Driver Framework (KMDF) helpers.

* ``WDF_FUNCTION_TABLE`` - index -> name of ``WdfFunctions[]`` entries, generated
  from the public KMDF ``wdffuncenum.h`` headers of Microsoft's MIT-licensed
  Windows-Driver-Frameworks project (see :mod:`.wdf_functions`).
* ``WDF_BIND_INFO`` parsing/building/scanning.  The layout follows the
  ``WDF_BIND_INFO`` and ``WDF_BIND_INFO2`` definitions published in that project
  (``fxldr.h``)::

      ULONG Size; PWCHAR Component; WDF_VERSION Version {Major, Minor, Build};
      ULONG FuncCount; WDFFUNC* FuncTable; PVOID Module;
      // WDF_BIND_INFO2 (KMDF >= 1.25 clients) appends five pointers:
      // MinimumVersionRequired, ClientVersionHigherThanFramework,
      // FuncCountPtr, StructCountPtr, StructTable

  ``Size`` is 0x30/0x20 (x64/x86) for the legacy layout and 0x58/0x34 for the
  extended one.  ``FuncTable`` points at the client's ``WdfFunctions_01xxx``
  pointer variable which the loader fills with the framework's table address.
* Callback field offsets of ``WDF_DRIVER_CONFIG``, ``WDF_IO_QUEUE_CONFIG`` and
  ``WDF_FILEOBJECT_CONFIG``, which follow from the structure definitions in the
  public KMDF headers (the members up to these callbacks are identical in the
  KMDF 1.15 to 1.33 headers).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Callable, Dict, List, Mapping, Optional, Tuple, Union

from .errors import ParseError
from .reader import ByteReader, as_bytes, check_int
from .wdf_functions import KMDF_FUNCTION_COUNTS, KMDF_FUNCTION_NAMES

__all__ = [
    "WDF_FUNCTION_TABLE", "KMDF_FUNCTION_COUNTS", "KMDF_COMPONENT_NAME",
    "WDF_BIND_INFO_LEGACY_SIZE", "WDF_BIND_INFO_EXTENDED_SIZE", "MAX_BIND_INFO_SIZE",
    "MAX_FUNC_COUNT", "WdfVersion", "WdfBindInfo", "parse_wdf_bind_info", "build_wdf_bind_info",
    "scan_wdf_bind_info", "find_utf16_string", "wdf_function_name", "wdf_function_index",
    "wdf_function_from_offset", "wdf_table_offset", "kmdf_function_count",
    "wdf_functions_symbol_name", "wdf_functions_struct_definition", "CallbackSource",
    "callback_sources", "WDF_DRIVER_CONFIG_CALLBACKS", "WDF_IO_QUEUE_CONFIG_CALLBACKS",
    "WDF_FILEOBJECT_CONFIG_CALLBACKS", "WDF_UNSAFE_BUFFER_FUNCTIONS",
    "WDF_PROBE_FUNCTIONS", "wdf_pfn_type_name",
]

#: ``WdfFunctions[]`` index -> function name (``WdfDriverCreate`` is 116, ``WdfDeviceCreate`` is 75).
WDF_FUNCTION_TABLE: Dict[int, str] = dict(enumerate(KMDF_FUNCTION_NAMES))
_NAME_TO_INDEX: Mapping[str, int] = MappingProxyType({name: i for i, name in enumerate(KMDF_FUNCTION_NAMES)})

KMDF_COMPONENT_NAME = "KmdfLibrary"

WDF_BIND_INFO_LEGACY_SIZE: Dict[int, int] = {8: 0x30, 4: 0x20}
WDF_BIND_INFO_EXTENDED_SIZE: Dict[int, int] = {8: 0x58, 4: 0x34}
MAX_BIND_INFO_SIZE = 0x400
MAX_FUNC_COUNT = 0x1000
_MAX_SCAN_HITS = 200_000
#: Start positions covered by one ``bytes.find`` call of :func:`_find` (bounds the time the GIL is held).
SEARCH_WINDOW = 1 << 20

#: KMDF calls that hand out raw (unprobed) user-mode buffers for METHOD_NEITHER.
WDF_UNSAFE_BUFFER_FUNCTIONS = frozenset({
    "WdfRequestRetrieveUnsafeUserInputBuffer",
    "WdfRequestRetrieveUnsafeUserOutputBuffer",
})
#: KMDF calls that probe and lock such buffers.
WDF_PROBE_FUNCTIONS = frozenset({
    "WdfRequestProbeAndLockUserBufferForRead",
    "WdfRequestProbeAndLockUserBufferForWrite",
})


@dataclass(frozen=True)
class _BindLayout:
    component: int
    version: int
    func_count: int
    func_table: int
    module: int
    extended: Tuple[int, int, int, int, int]
    legacy_size: int
    extended_size: int


_BIND_LAYOUTS: Mapping[int, _BindLayout] = MappingProxyType({
    8: _BindLayout(0x08, 0x10, 0x1C, 0x20, 0x28, (0x30, 0x38, 0x40, 0x48, 0x50), 0x30, 0x58),
    4: _BindLayout(0x04, 0x08, 0x14, 0x18, 0x1C, (0x20, 0x24, 0x28, 0x2C, 0x30), 0x20, 0x34),
})


def _layout(pointer_size: object) -> _BindLayout:
    if isinstance(pointer_size, bool) or pointer_size not in (4, 8):
        raise ParseError(f"unsupported pointer size {pointer_size!r}")
    return _BIND_LAYOUTS[pointer_size]  # type: ignore[index]


@dataclass(frozen=True)
class WdfVersion:
    major: int
    minor: int
    build: int = 0

    def __post_init__(self) -> None:
        check_int(self.major, "major", 0, 0xFFFFFFFF)
        check_int(self.minor, "minor", 0, 0xFFFFFFFF)
        check_int(self.build, "build", 0, 0xFFFFFFFF)

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.build}"

    @property
    def short(self) -> str:
        return f"{self.major}.{self.minor}"


@dataclass(frozen=True)
class WdfBindInfo:
    """A decoded ``WDF_BIND_INFO``.  ``func_table_rva`` is ``None`` if outside the image."""

    version: WdfVersion
    func_count: int
    func_table_rva: Optional[int]
    size: int
    pointer_size: int
    component_va: int
    func_table_va: int
    module_va: int = 0
    min_version_required_va: Optional[int] = None
    client_version_higher_va: Optional[int] = None
    function_count_va: Optional[int] = None
    structure_count_va: Optional[int] = None
    structures_va: Optional[int] = None
    offset: int = 0

    @property
    def is_extended(self) -> bool:
        return self.min_version_required_va is not None

    @property
    def functions_symbol_name(self) -> str:
        return wdf_functions_symbol_name(self.version)

    @property
    def known_function_count(self) -> Optional[int]:
        """``WdfFunctionTableNumEntries`` of the bound version, when its headers are known."""
        return KMDF_FUNCTION_COUNTS.get((self.version.major, self.version.minor))

    @property
    def usable_function_count(self) -> int:
        """Number of table entries that can be named (bounded by the bundled table)."""
        return min(self.func_count, len(KMDF_FUNCTION_NAMES))


def parse_wdf_bind_info(
    data: Union[bytes, bytearray, memoryview],
    offset: int = 0,
    *,
    pointer_size: int = 8,
    image_base: int = 0,
) -> WdfBindInfo:
    """Decode a ``WDF_BIND_INFO`` located at ``offset`` inside ``data``.

    ``image_base`` converts the ``FuncTable`` virtual address into an RVA.
    Raises :class:`ParseError` when the bytes do not form a plausible structure.
    """
    layout = _layout(pointer_size)
    reader = ByteReader(data)
    check_int(offset, "offset", 0, reader.size)
    check_int(image_base, "image_base", 0, (1 << 64) - 1)
    size = reader.peek_uint(offset, 4)
    if size < layout.legacy_size:
        raise ParseError(f"WDF_BIND_INFO.Size 0x{size:x} smaller than 0x{layout.legacy_size:x}", offset)
    if size > MAX_BIND_INFO_SIZE or size % 4:
        raise ParseError(f"implausible WDF_BIND_INFO.Size 0x{size:x}", offset)
    reader.peek_bytes(offset, min(size, layout.extended_size))  # bounds check for every field read below
    component = reader.peek_uint(offset + layout.component, pointer_size)
    major = reader.peek_uint(offset + layout.version, 4)
    minor = reader.peek_uint(offset + layout.version + 4, 4)
    build = reader.peek_uint(offset + layout.version + 8, 4)
    func_count = reader.peek_uint(offset + layout.func_count, 4)
    func_table = reader.peek_uint(offset + layout.func_table, pointer_size)
    module = reader.peek_uint(offset + layout.module, pointer_size)
    if major not in (1, 2) or minor > 255 or build > 0xFFFF:
        raise ParseError(f"implausible WDF version {major}.{minor}.{build}", offset)
    if not 1 <= func_count <= MAX_FUNC_COUNT:
        raise ParseError(f"implausible FuncCount {func_count}", offset)
    if component == 0 or func_table == 0:
        raise ParseError("NULL Component or FuncTable pointer", offset)
    extended: List[Optional[int]] = [None] * 5
    if size >= layout.extended_size:
        extended = [reader.peek_uint(offset + field_offset, pointer_size) for field_offset in layout.extended]
    delta = func_table - image_base
    return WdfBindInfo(
        version=WdfVersion(major, minor, build),
        func_count=func_count,
        func_table_rva=delta if 0 <= delta <= 0xFFFFFFFF else None,
        size=size,
        pointer_size=pointer_size,
        component_va=component,
        func_table_va=func_table,
        module_va=module,
        min_version_required_va=extended[0],
        client_version_higher_va=extended[1],
        function_count_va=extended[2],
        structure_count_va=extended[3],
        structures_va=extended[4],
        offset=offset,
    )


def build_wdf_bind_info(info: WdfBindInfo) -> bytes:
    """Serialise ``info`` back to its in-memory representation (``info.size`` bytes)."""
    if not isinstance(info, WdfBindInfo):
        raise ParseError("build_wdf_bind_info expects a WdfBindInfo")
    layout = _layout(info.pointer_size)
    size = check_int(info.size, "size", layout.legacy_size, MAX_BIND_INFO_SIZE)
    if size % 4:
        raise ParseError("size must be a multiple of 4")
    pmax = (1 << (8 * info.pointer_size)) - 1
    out = bytearray(size)

    def put(offset: int, value: int, width: int) -> None:
        out[offset:offset + width] = check_int(value, "field", 0, (1 << (8 * width)) - 1).to_bytes(width, "little")

    put(0, size, 4)
    put(layout.component, check_int(info.component_va, "component_va", 0, pmax), info.pointer_size)
    put(layout.version, info.version.major, 4)
    put(layout.version + 4, info.version.minor, 4)
    put(layout.version + 8, info.version.build, 4)
    put(layout.func_count, check_int(info.func_count, "func_count", 0, 0xFFFFFFFF), 4)
    put(layout.func_table, check_int(info.func_table_va, "func_table_va", 0, pmax), info.pointer_size)
    put(layout.module, check_int(info.module_va, "module_va", 0, pmax), info.pointer_size)
    extended = (
        info.min_version_required_va, info.client_version_higher_va, info.function_count_va,
        info.structure_count_va, info.structures_va,
    )
    if size >= layout.extended_size:
        for field_offset, value in zip(layout.extended, extended):
            put(field_offset, 0 if value is None else value, info.pointer_size)
    elif any(value is not None for value in extended):
        raise ParseError("extended fields require Size >= extended layout size")
    return bytes(out)


def _find(blob: bytes, needle: bytes, start: int, check: Optional[Callable[[], None]] = None) -> int:
    """``blob.find(needle, start)`` done in windows of :data:`SEARCH_WINDOW` start positions.

    Each search sees ``len(needle) - 1`` bytes past its window (overlap = longest
    match - 1), so the result equals one whole-buffer ``find`` while no single C-level
    call scans more than about one window.  ``check`` runs between windows and may
    raise to cancel.
    """
    size, reach = len(blob), len(needle) - 1
    position = start
    while position < size:
        window = position + SEARCH_WINDOW
        if window >= size:
            return blob.find(needle, position)
        index = blob.find(needle, position, window + reach)
        if index >= 0:
            return index
        position = window
        if check is not None:
            check()
    return -1


def scan_wdf_bind_info(
    data: Union[bytes, bytearray, memoryview],
    *,
    base_va: int,
    pointer_size: int = 8,
    component_va: Optional[int] = None,
    image_base: int = 0,
    max_results: int = 16,
    check: Optional[Callable[[], None]] = None,
) -> List[WdfBindInfo]:
    """Locate ``WDF_BIND_INFO`` structures inside ``data`` (mapped at ``base_va``).

    With ``component_va`` (address of the ``L"KmdfLibrary"`` string) candidates are
    found through references to that string; otherwise the ``Size`` signature is
    used.  Each candidate must be pointer-aligned and parse successfully.  Returned
    objects carry ``offset`` relative to ``data``.  ``check`` is called between
    search windows and may raise to cancel.
    """
    layout = _layout(pointer_size)
    blob = as_bytes(data)
    check_int(base_va, "base_va", 0, (1 << 64) - 1)
    check_int(max_results, "max_results", 1, 4096)
    found: Dict[int, WdfBindInfo] = {}

    def try_at(struct_offset: int) -> None:
        if struct_offset < 0 or struct_offset in found or (base_va + struct_offset) % pointer_size:
            return
        try:
            info = parse_wdf_bind_info(blob, struct_offset, pointer_size=pointer_size, image_base=image_base)
        except ParseError:
            return
        if component_va is not None and info.component_va != component_va:
            return
        found[struct_offset] = info

    needles: List[Tuple[bytes, int]] = []
    if component_va is not None:
        check_int(component_va, "component_va", 1, (1 << (8 * pointer_size)) - 1)
        needles.append((component_va.to_bytes(pointer_size, "little"), layout.component))
    else:
        needles.append((layout.legacy_size.to_bytes(4, "little"), 0))
        needles.append((layout.extended_size.to_bytes(4, "little"), 0))
    attempts = 0
    for needle, delta in needles:
        start = 0
        while len(found) < max_results and attempts < _MAX_SCAN_HITS:
            index = _find(blob, needle, start, check)
            if index < 0:
                break
            attempts += 1
            start = index + 1
            try_at(index - delta)
    return [found[key] for key in sorted(found)][:max_results]


def find_utf16_string(
    data: Union[bytes, bytearray, memoryview],
    text: str,
    *,
    terminated: bool = True,
    max_hits: int = 16,
    check: Optional[Callable[[], None]] = None,
) -> List[int]:
    """Offsets of the UTF-16LE encoding of ``text`` (NUL-terminated by default).

    ``check`` is called between search windows and may raise to cancel."""
    blob = as_bytes(data)
    if not isinstance(text, str) or not text or len(text) > 1024:
        raise ParseError("search text must be a non-empty string of at most 1024 characters")
    check_int(max_hits, "max_hits", 1, 4096)
    needle = (text + ("\0" if terminated else "")).encode("utf-16-le")
    hits: List[int] = []
    start = 0
    while len(hits) < max_hits:
        index = _find(blob, needle, start, check)
        if index < 0:
            break
        hits.append(index)
        start = index + 2
    return hits


def wdf_function_name(index: object) -> Optional[str]:
    if isinstance(index, bool) or not isinstance(index, int):
        return None
    return WDF_FUNCTION_TABLE.get(index)


def wdf_function_index(name: object) -> Optional[int]:
    if not isinstance(name, str):
        return None
    return _NAME_TO_INDEX.get(name)


def wdf_function_from_offset(offset: object, pointer_size: int = 8, func_count: Optional[int] = None) -> Optional[str]:
    """Name of the function stored at byte ``offset`` of the function table."""
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        return None
    if isinstance(pointer_size, bool) or pointer_size not in (4, 8) or offset % pointer_size:
        return None
    index = offset // pointer_size
    if func_count is not None and not (isinstance(func_count, int) and index < func_count):
        return None
    return WDF_FUNCTION_TABLE.get(index)


def wdf_table_offset(name: str, pointer_size: int = 8) -> int:
    """Byte offset of ``name`` inside the function table (``WdfDeviceCreate`` -> 0x258 on x64)."""
    index = wdf_function_index(name)
    if index is None:
        raise ParseError(f"unknown WDF function {str(name)[:64]!r}")
    _layout(pointer_size)
    return index * pointer_size


def kmdf_function_count(major: int, minor: int) -> Optional[int]:
    return KMDF_FUNCTION_COUNTS.get((major, minor))


def wdf_functions_symbol_name(version: Union[WdfVersion, Tuple[int, int]]) -> str:
    """Client symbol name used by the WDK stubs: KMDF 1.15 -> ``WdfFunctions_01015``."""
    if isinstance(version, WdfVersion):
        major, minor = version.major, version.minor
    else:
        major, minor = version
    check_int(major, "major", 0, 99)
    check_int(minor, "minor", 0, 999)
    return f"WdfFunctions_{major:02d}{minor:03d}"


def wdf_pfn_type_name(function_name: str) -> str:
    """WDK typedef of a table entry: ``WdfDriverCreate`` -> ``PFN_WDFDRIVERCREATE``."""
    if not isinstance(function_name, str) or not function_name.isidentifier():
        raise ParseError("function name must be a C identifier")
    return "PFN_" + function_name.upper()


def wdf_functions_struct_definition(func_count: Optional[int] = None, struct_name: str = "WDFFUNCTIONS",
                                    member_types: Optional[Mapping[str, str]] = None) -> str:
    """C declaration of the function table as a struct of named function pointers.

    ``member_types`` maps function names to a type to use instead of ``void*``
    (the ``PFN_WDF*`` typedefs when the view's type libraries provide them).
    """
    if not struct_name.isidentifier():
        raise ParseError("struct name must be a C identifier")
    count = len(KMDF_FUNCTION_NAMES) if func_count is None else check_int(func_count, "func_count", 1, MAX_FUNC_COUNT)
    types = dict(member_types or {})
    lines = [f"struct {struct_name}", "{"]
    for index in range(count):
        name = WDF_FUNCTION_TABLE.get(index, f"WdfUnknownFunction{index}")
        member_type = types.get(name, "void*")
        if not isinstance(member_type, str) or not member_type.replace("*", "").strip().isidentifier():
            member_type = "void*"
        lines.append(f"    {member_type} {name};")
    lines.append("};")
    return "\n".join(lines)


WDF_DRIVER_CONFIG_CALLBACKS: Dict[int, Tuple[Tuple[str, int], ...]] = {
    8: (("EvtDriverDeviceAdd", 0x08), ("EvtDriverUnload", 0x10)),
    4: (("EvtDriverDeviceAdd", 0x04), ("EvtDriverUnload", 0x08)),
}
WDF_IO_QUEUE_CONFIG_CALLBACKS: Dict[int, Tuple[Tuple[str, int], ...]] = {
    8: (
        ("EvtIoDefault", 0x10), ("EvtIoRead", 0x18), ("EvtIoWrite", 0x20), ("EvtIoDeviceControl", 0x28),
        ("EvtIoInternalDeviceControl", 0x30), ("EvtIoStop", 0x38), ("EvtIoResume", 0x40),
        ("EvtIoCanceledOnQueue", 0x48),
    ),
    4: (
        ("EvtIoDefault", 0x10), ("EvtIoRead", 0x14), ("EvtIoWrite", 0x18), ("EvtIoDeviceControl", 0x1C),
        ("EvtIoInternalDeviceControl", 0x20), ("EvtIoStop", 0x24), ("EvtIoResume", 0x28),
        ("EvtIoCanceledOnQueue", 0x2C),
    ),
}
WDF_FILEOBJECT_CONFIG_CALLBACKS: Dict[int, Tuple[Tuple[str, int], ...]] = {
    8: (("EvtDeviceFileCreate", 0x08), ("EvtFileClose", 0x10), ("EvtFileCleanup", 0x18)),
    4: (("EvtDeviceFileCreate", 0x04), ("EvtFileClose", 0x08), ("EvtFileCleanup", 0x0C)),
}


@dataclass(frozen=True)
class CallbackSource:
    """Where a KMDF API receives callbacks: ``params[param_index]`` of the table call.

    ``fields`` lists struct member offsets when the parameter points to a config
    structure; ``direct_name`` names the callback when the parameter *is* the
    function pointer.  Parameter 0 is always ``WdfDriverGlobals``.
    """

    function: str
    param_index: int
    fields: Tuple[Tuple[str, int], ...] = ()
    direct_name: str = ""
    #: parameter holding an IRP major function number (``WdfDeviceInitAssignWdmIrpPreprocessCallback``)
    major_param: Optional[int] = None


def callback_sources(pointer_size: int = 8) -> Tuple[CallbackSource, ...]:
    _layout(pointer_size)
    return (
        CallbackSource("WdfDriverCreate", 4, WDF_DRIVER_CONFIG_CALLBACKS[pointer_size]),
        CallbackSource("WdfIoQueueCreate", 2, WDF_IO_QUEUE_CONFIG_CALLBACKS[pointer_size]),
        CallbackSource("WdfDeviceInitSetFileObjectConfig", 2, WDF_FILEOBJECT_CONFIG_CALLBACKS[pointer_size]),
        CallbackSource("WdfDeviceInitSetIoInCallerContextCallback", 2, (), "EvtIoInCallerContext"),
        # (Globals, DeviceInit, EvtDeviceWdmIrpPreprocess, MajorFunction, MinorFunctions, NumMinorFunctions)
        CallbackSource("WdfDeviceInitAssignWdmIrpPreprocessCallback", 2, (), "EvtDeviceWdmIrpPreprocess", 3),
    )


def with_offset(info: WdfBindInfo, offset: int) -> WdfBindInfo:
    """Copy of ``info`` with a different ``offset`` (e.g. rebased to a virtual address)."""
    return replace(info, offset=check_int(offset, "offset", 0, (1 << 64) - 1))
