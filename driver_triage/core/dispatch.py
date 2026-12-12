"""WDM ``DRIVER_OBJECT`` layout and dispatch-table reconstruction.

The offsets follow from the public definitions of ``DRIVER_OBJECT``,
``DRIVER_EXTENSION``, ``IRP``, ``IO_STACK_LOCATION``, ``FAST_IO_DISPATCH`` and
``WDF_REQUEST_PARAMETERS`` in Microsoft's driver documentation (also published
in machine-readable form, for example in Microsoft's MIT-licensed windows-sys
crate and Windows-Driver-Frameworks headers) with the natural alignment of
AMD64 and x86; they were cross-checked with ``offsetof`` under MSVC.  ARM64
uses the same 64-bit layout as AMD64.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .errors import ParseError

__all__ = [
    "IRP_MJ_MAXIMUM_FUNCTION", "MAJOR_FUNCTION_TABLE", "MAJOR_FUNCTION_SHORT_NAMES",
    "IRP_MJ_CREATE", "IRP_MJ_CLOSE", "IRP_MJ_READ", "IRP_MJ_WRITE", "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL", "IRP_MJ_CLEANUP", "IRP_MJ_POWER", "IRP_MJ_PNP",
    "IRP_MJ_FILE_SYSTEM_CONTROL", "IRP_MJ_SYSTEM_CONTROL", "CONTROL_MAJORS",
    "MAJOR_FUNCTION_OFFSETS", "DriverObjectLayout", "LAYOUT_X64", "LAYOUT_X86",
    "driver_object_layout", "layout_for_arch", "major_function_name", "major_function_offset",
    "major_function_index", "DriverObjectField", "classify_driver_object_offset",
    "DriverObjectStore", "DispatchEntry", "DispatchTable", "build_dispatch_table",
    "suggest_handler_name", "IrpLayout", "IRP_LAYOUT_X64", "IRP_LAYOUT_X86", "irp_layout",
    "majors_from_mapping", "WdfRequestParametersLayout", "WDF_PARAMS_X64", "WDF_PARAMS_X86",
    "wdf_params_layout", "FAST_IO_DEVICE_CONTROL_OFFSET", "fast_io_device_control_offset",
]

IRP_MJ_CREATE = 0x00
IRP_MJ_CLOSE = 0x02
IRP_MJ_READ = 0x03
IRP_MJ_WRITE = 0x04
IRP_MJ_FILE_SYSTEM_CONTROL = 0x0D
IRP_MJ_DEVICE_CONTROL = 0x0E
IRP_MJ_INTERNAL_DEVICE_CONTROL = 0x0F
IRP_MJ_CLEANUP = 0x12
IRP_MJ_POWER = 0x16
IRP_MJ_SYSTEM_CONTROL = 0x17
IRP_MJ_PNP = 0x1B
IRP_MJ_MAXIMUM_FUNCTION = 0x1B

#: Majors whose requests carry a CTL_CODE-format control code (FSCTL / IOCTL).
CONTROL_MAJORS = (IRP_MJ_FILE_SYSTEM_CONTROL, IRP_MJ_DEVICE_CONTROL, IRP_MJ_INTERNAL_DEVICE_CONTROL)

#: IRP major function index -> ``IRP_MJ_*`` name (the documented IRP major function codes).
MAJOR_FUNCTION_TABLE: Dict[int, str] = {
    0x00: "IRP_MJ_CREATE",
    0x01: "IRP_MJ_CREATE_NAMED_PIPE",
    0x02: "IRP_MJ_CLOSE",
    0x03: "IRP_MJ_READ",
    0x04: "IRP_MJ_WRITE",
    0x05: "IRP_MJ_QUERY_INFORMATION",
    0x06: "IRP_MJ_SET_INFORMATION",
    0x07: "IRP_MJ_QUERY_EA",
    0x08: "IRP_MJ_SET_EA",
    0x09: "IRP_MJ_FLUSH_BUFFERS",
    0x0A: "IRP_MJ_QUERY_VOLUME_INFORMATION",
    0x0B: "IRP_MJ_SET_VOLUME_INFORMATION",
    0x0C: "IRP_MJ_DIRECTORY_CONTROL",
    0x0D: "IRP_MJ_FILE_SYSTEM_CONTROL",
    0x0E: "IRP_MJ_DEVICE_CONTROL",
    0x0F: "IRP_MJ_INTERNAL_DEVICE_CONTROL",
    0x10: "IRP_MJ_SHUTDOWN",
    0x11: "IRP_MJ_LOCK_CONTROL",
    0x12: "IRP_MJ_CLEANUP",
    0x13: "IRP_MJ_CREATE_MAILSLOT",
    0x14: "IRP_MJ_QUERY_SECURITY",
    0x15: "IRP_MJ_SET_SECURITY",
    0x16: "IRP_MJ_POWER",
    0x17: "IRP_MJ_SYSTEM_CONTROL",
    0x18: "IRP_MJ_DEVICE_CHANGE",
    0x19: "IRP_MJ_QUERY_QUOTA",
    0x1A: "IRP_MJ_SET_QUOTA",
    0x1B: "IRP_MJ_PNP",
}

#: Index -> name without the ``IRP_MJ_`` prefix (``0 -> "CREATE"``).
MAJOR_FUNCTION_SHORT_NAMES: Dict[int, str] = {
    index: name[len("IRP_MJ_"):] for index, name in MAJOR_FUNCTION_TABLE.items()
}

#: Offset of ``DRIVER_OBJECT.MajorFunction`` keyed by architecture family.
MAJOR_FUNCTION_OFFSETS: Dict[str, int] = {"x64": 0x70, "x86": 0x38}


@dataclass(frozen=True)
class DriverObjectLayout:
    """Field offsets of ``DRIVER_OBJECT`` / ``DRIVER_EXTENSION`` for one pointer width."""

    pointer_size: int
    fields: Tuple[Tuple[str, int], ...]
    major_function: int
    size: int
    extension_add_device: int

    def offset_of(self, name: str) -> int:
        for field_name, offset in self.fields:
            if field_name == name:
                return offset
        raise KeyError(name)

    def field_at(self, offset: int) -> Optional[str]:
        for field_name, field_offset in self.fields:
            if field_offset == offset:
                return field_name
        return None


LAYOUT_X64 = DriverObjectLayout(
    pointer_size=8,
    fields=(
        ("Type", 0x00), ("Size", 0x02), ("DeviceObject", 0x08), ("Flags", 0x10),
        ("DriverStart", 0x18), ("DriverSize", 0x20), ("DriverSection", 0x28),
        ("DriverExtension", 0x30), ("DriverName", 0x38), ("HardwareDatabase", 0x48),
        ("FastIoDispatch", 0x50), ("DriverInit", 0x58), ("DriverStartIo", 0x60),
        ("DriverUnload", 0x68),
    ),
    major_function=0x70,
    size=0x150,
    extension_add_device=0x08,
)

LAYOUT_X86 = DriverObjectLayout(
    pointer_size=4,
    fields=(
        ("Type", 0x00), ("Size", 0x02), ("DeviceObject", 0x04), ("Flags", 0x08),
        ("DriverStart", 0x0C), ("DriverSize", 0x10), ("DriverSection", 0x14),
        ("DriverExtension", 0x18), ("DriverName", 0x1C), ("HardwareDatabase", 0x24),
        ("FastIoDispatch", 0x28), ("DriverInit", 0x2C), ("DriverStartIo", 0x30),
        ("DriverUnload", 0x34),
    ),
    major_function=0x38,
    size=0xA8,
    extension_add_device=0x04,
)

_ARCH_ALIASES = {
    "x64": 8, "amd64": 8, "x86_64": 8, "x86-64": 8, "aarch64": 8, "arm64": 8,
    "windows-x86_64": 8, "windows-aarch64": 8,
    "x86": 4, "i386": 4, "i686": 4, "x86_32": 4, "windows-x86": 4, "armv7": 4, "thumb2": 4,
}


def driver_object_layout(pointer_size: int) -> DriverObjectLayout:
    """Layout for a pointer width of 8 (AMD64/ARM64) or 4 (x86)."""
    if pointer_size == 8 and not isinstance(pointer_size, bool):
        return LAYOUT_X64
    if pointer_size == 4 and not isinstance(pointer_size, bool):
        return LAYOUT_X86
    raise ParseError(f"unsupported pointer size {pointer_size!r}")


def layout_for_arch(arch: str) -> DriverObjectLayout:
    """Layout for an architecture name such as ``"x64"``, ``"x86_64"`` or ``"x86"``."""
    if not isinstance(arch, str):
        raise ParseError("architecture name must be a string")
    size = _ARCH_ALIASES.get(arch.strip().lower())
    if size is None:
        raise ParseError(f"unsupported architecture {arch[:32]!r}")
    return driver_object_layout(size)


def _check_index(index: object) -> int:
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= IRP_MJ_MAXIMUM_FUNCTION:
        raise ParseError(f"IRP major function index out of range: {index!r}")
    return index


def major_function_name(index: int) -> str:
    return MAJOR_FUNCTION_TABLE[_check_index(index)]


def major_function_offset(index: int, pointer_size: int = 8) -> int:
    """Offset of ``DriverObject->MajorFunction[index]``."""
    layout = driver_object_layout(pointer_size)
    return layout.major_function + _check_index(index) * layout.pointer_size


def major_function_index(offset: int, pointer_size: int = 8) -> Optional[int]:
    """Inverse of :func:`major_function_offset`; ``None`` if ``offset`` is not a slot."""
    layout = driver_object_layout(pointer_size)
    if isinstance(offset, bool) or not isinstance(offset, int):
        return None
    relative = offset - layout.major_function
    if relative < 0 or relative % layout.pointer_size:
        return None
    index = relative // layout.pointer_size
    return index if index <= IRP_MJ_MAXIMUM_FUNCTION else None


@dataclass(frozen=True)
class DriverObjectField:
    """A recognised ``DRIVER_OBJECT`` member referenced by an offset."""

    name: str
    offset: int
    major: Optional[int] = None

    @property
    def is_major_function(self) -> bool:
        return self.major is not None


def classify_driver_object_offset(offset: int, pointer_size: int = 8) -> Optional[DriverObjectField]:
    """Name the ``DRIVER_OBJECT`` member at ``offset`` (``None`` if not a member start)."""
    layout = driver_object_layout(pointer_size)
    if isinstance(offset, bool) or not isinstance(offset, int):
        return None
    index = major_function_index(offset, pointer_size)
    if index is not None:
        return DriverObjectField(f"MajorFunction[{MAJOR_FUNCTION_TABLE[index]}]", offset, index)
    name = layout.field_at(offset)
    if name is None:
        return None
    return DriverObjectField(name, offset)


@dataclass(frozen=True)
class DriverObjectStore:
    """A constant stored relative to a ``DRIVER_OBJECT`` (or ``DRIVER_EXTENSION``) pointer."""

    offset: int
    value: int
    address: int = 0
    via_extension: bool = False
    #: ``True`` for a loop/``rep stos`` that writes ``value`` into every ``MajorFunction`` slot.
    fill: bool = False


@dataclass(frozen=True)
class DispatchEntry:
    major: int
    name: str
    handler: int
    store_address: int = 0
    #: ``True`` when the slot was set by a fill loop over all ``MajorFunction`` entries.
    via_fill: bool = False


@dataclass(frozen=True)
class DispatchTable:
    """Recovered driver entry points (later stores win, mirroring program order)."""

    pointer_size: int
    entries: Tuple[DispatchEntry, ...] = ()
    unload: Optional[int] = None
    start_io: Optional[int] = None
    add_device: Optional[int] = None
    fast_io_dispatch: Optional[int] = None
    overwritten: Tuple[DriverObjectStore, ...] = field(default=())
    #: ``FAST_IO_DISPATCH.FastIoDeviceControl`` when it could be resolved.
    fast_io_device_control: Optional[int] = None

    def handler_for(self, major: int) -> Optional[int]:
        for entry in self.entries:
            if entry.major == major:
                return entry.handler
        return None

    @property
    def majors(self) -> Dict[int, int]:
        return {entry.major: entry.handler for entry in self.entries}

    def handlers_by_address(self) -> Dict[int, Tuple[int, ...]]:
        grouped: Dict[int, List[int]] = {}
        for entry in self.entries:
            grouped.setdefault(entry.handler, []).append(entry.major)
        return {handler: tuple(sorted(majors)) for handler, majors in sorted(grouped.items())}

    @property
    def device_control_handler(self) -> Optional[int]:
        return self.handler_for(IRP_MJ_DEVICE_CONTROL)

    @property
    def is_empty(self) -> bool:
        return (not self.entries and self.unload is None and self.start_io is None and self.add_device is None
                and self.fast_io_dispatch is None and self.fast_io_device_control is None)

    def fill_handlers(self) -> Tuple[int, ...]:
        """Handlers that were installed by a fill loop (sorted, unique)."""
        return tuple(sorted({e.handler for e in self.entries if e.via_fill}))


_MAX_STORES = 100_000


def build_dispatch_table(stores: Iterable[DriverObjectStore], pointer_size: int = 8) -> DispatchTable:
    """Fold observed stores into a :class:`DispatchTable`.

    Stores of zero, stores to non-pointer members, misaligned slots and offsets
    outside the structure are ignored.  When a member is written more than once
    the last store wins and the earlier ones are reported in ``overwritten``.
    A ``fill`` store sets every ``MajorFunction`` slot; explicit stores that
    follow it override individual slots without being reported as overwrites.
    """
    layout = driver_object_layout(pointer_size)
    majors: Dict[int, DispatchEntry] = {}
    singles: Dict[str, DriverObjectStore] = {}
    overwritten: List[DriverObjectStore] = []
    pointer_members = {"DriverUnload": "unload", "DriverStartIo": "start_io", "FastIoDispatch": "fast_io_dispatch"}
    for count, store in enumerate(stores):
        if count >= _MAX_STORES:
            break
        if not isinstance(store, DriverObjectStore):
            raise ParseError("build_dispatch_table expects DriverObjectStore items")
        value, offset = store.value, store.offset
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            continue
        if isinstance(offset, bool) or not isinstance(offset, int):
            continue
        if store.fill and not store.via_extension:
            for index in range(IRP_MJ_MAXIMUM_FUNCTION + 1):
                previous_entry = majors.get(index)
                if previous_entry is not None and not previous_entry.via_fill and previous_entry.handler != value:
                    overwritten.append(DriverObjectStore(major_function_offset(index, pointer_size),
                                                         previous_entry.handler, previous_entry.store_address))
                majors[index] = DispatchEntry(index, MAJOR_FUNCTION_TABLE[index], value, store.address, True)
            continue
        if store.via_extension:
            if offset == layout.extension_add_device:
                previous = singles.get("add_device")
                if previous is not None and (previous.value, previous.address) != (value, store.address):
                    overwritten.append(previous)
                singles["add_device"] = store
            continue
        index = major_function_index(offset, pointer_size)
        if index is not None:
            previous_entry = majors.get(index)
            if previous_entry is not None and not previous_entry.via_fill and (
                previous_entry.handler, previous_entry.store_address
            ) != (value, store.address):
                overwritten.append(DriverObjectStore(offset, previous_entry.handler, previous_entry.store_address))
            majors[index] = DispatchEntry(index, MAJOR_FUNCTION_TABLE[index], value, store.address)
            continue
        member = layout.field_at(offset)
        key = pointer_members.get(member or "")
        if key is None:
            continue
        previous = singles.get(key)
        if previous is not None and (previous.value, previous.address) != (value, store.address):
            overwritten.append(previous)
        singles[key] = store
    return DispatchTable(
        pointer_size=pointer_size,
        entries=tuple(majors[index] for index in sorted(majors)),
        unload=singles["unload"].value if "unload" in singles else None,
        start_io=singles["start_io"].value if "start_io" in singles else None,
        add_device=singles["add_device"].value if "add_device" in singles else None,
        fast_io_dispatch=singles["fast_io_dispatch"].value if "fast_io_dispatch" in singles else None,
        overwritten=tuple(overwritten),
    )


def _camel(short: str) -> str:
    return "".join(part.capitalize() for part in short.split("_"))


def suggest_handler_name(majors: Sequence[int], via_fill: bool = False) -> str:
    """Conventional name for a routine serving ``majors``.

    ``[14] -> "DispatchDeviceControl"``, ``[0, 2] -> "DispatchCreateClose"``,
    four or more majors -> ``"DispatchShared"`` (``"DispatchDefault"`` when the
    routine was installed by a loop over every ``MajorFunction`` slot).
    """
    unique = sorted({_check_index(m) for m in majors})
    if not unique:
        raise ParseError("suggest_handler_name needs at least one major function")
    if len(unique) > 3:
        return "DispatchDefault" if via_fill else "DispatchShared"
    return "Dispatch" + "".join(_camel(MAJOR_FUNCTION_SHORT_NAMES[m]) for m in unique)


@dataclass(frozen=True)
class IrpLayout:
    """Offsets inside ``IRP`` and ``IO_STACK_LOCATION`` used by handler analysis."""

    pointer_size: int
    irp_mdl_address: int
    irp_system_buffer: int
    irp_requestor_mode: int
    irp_user_buffer: int
    irp_current_stack_location: int
    iosl_output_buffer_length: int
    iosl_input_buffer_length: int
    iosl_io_control_code: int
    iosl_type3_input_buffer: int
    irp_io_status_information: int = 0


IRP_LAYOUT_X64 = IrpLayout(8, 0x08, 0x18, 0x40, 0x70, 0xB8, 0x08, 0x10, 0x18, 0x20, 0x38)
IRP_LAYOUT_X86 = IrpLayout(4, 0x04, 0x0C, 0x20, 0x3C, 0x60, 0x04, 0x08, 0x0C, 0x10, 0x1C)


@dataclass(frozen=True)
class WdfRequestParametersLayout:
    """``WDF_REQUEST_PARAMETERS.Parameters.DeviceIoControl`` member offsets (wdfrequest.h)."""

    pointer_size: int
    output_buffer_length: int
    input_buffer_length: int
    io_control_code: int
    type3_input_buffer: int


WDF_PARAMS_X64 = WdfRequestParametersLayout(8, 0x08, 0x10, 0x18, 0x20)
WDF_PARAMS_X86 = WdfRequestParametersLayout(4, 0x08, 0x0C, 0x10, 0x14)

#: ``FAST_IO_DISPATCH.FastIoDeviceControl`` offset (ntddk.h; ``SizeOfFastIoDispatch`` is pointer-aligned).
FAST_IO_DEVICE_CONTROL_OFFSET: Dict[int, int] = {8: 0x50, 4: 0x28}


def wdf_params_layout(pointer_size: int) -> WdfRequestParametersLayout:
    if pointer_size == 8 and not isinstance(pointer_size, bool):
        return WDF_PARAMS_X64
    if pointer_size == 4 and not isinstance(pointer_size, bool):
        return WDF_PARAMS_X86
    raise ParseError(f"unsupported pointer size {pointer_size!r}")


def fast_io_device_control_offset(pointer_size: int) -> int:
    driver_object_layout(pointer_size)
    return FAST_IO_DEVICE_CONTROL_OFFSET[pointer_size]


def irp_layout(pointer_size: int) -> IrpLayout:
    if pointer_size == 8 and not isinstance(pointer_size, bool):
        return IRP_LAYOUT_X64
    if pointer_size == 4 and not isinstance(pointer_size, bool):
        return IRP_LAYOUT_X86
    raise ParseError(f"unsupported pointer size {pointer_size!r}")


def majors_from_mapping(handlers: Mapping[int, int]) -> Dict[int, Tuple[int, ...]]:
    """Group a ``{major: handler}`` mapping by handler address."""
    grouped: Dict[int, List[int]] = {}
    for major, handler in handlers.items():
        grouped.setdefault(handler, []).append(_check_index(major))
    return {h: tuple(sorted(m)) for h, m in sorted(grouped.items())}
