"""Bounds-checked little-endian byte reader used by every binary parser.

All failures (truncation, bad offsets, wrong input types) are reported as
:class:`~driver_triage.core.errors.ParseError`; no ``IndexError`` or
``struct.error`` can escape from here.
"""

from __future__ import annotations

from typing import Union

from .errors import ParseError

__all__ = ["ByteReader", "as_bytes", "check_int", "MAX_INPUT_SIZE"]

BytesLike = Union[bytes, bytearray, memoryview]

#: Hard cap on the size of any single buffer handed to a core parser (256 MiB).
MAX_INPUT_SIZE = 256 * 1024 * 1024

_WIDTHS = (1, 2, 4, 8)


def as_bytes(data: object, what: str = "data", max_size: int = MAX_INPUT_SIZE) -> bytes:
    """Return ``data`` as immutable ``bytes`` or raise :class:`ParseError`."""
    if isinstance(data, bytes):
        result = data
    elif isinstance(data, (bytearray, memoryview)):
        try:
            result = bytes(data)
        except (TypeError, ValueError, BufferError) as exc:  # e.g. released memoryview
            raise ParseError(f"{what}: unusable buffer ({exc.__class__.__name__})") from None
    else:
        raise ParseError(f"{what}: expected bytes-like object, got {type(data).__name__}")
    if len(result) > max_size:
        raise ParseError(f"{what}: {len(result)} bytes exceeds limit of {max_size}")
    return result


def check_int(value: object, what: str, minimum: int = 0, maximum: int = (1 << 64) - 1) -> int:
    """Validate that ``value`` is a real ``int`` (not ``bool``) within ``[minimum, maximum]``."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"{what}: expected int, got {type(value).__name__}")
    if value < minimum or value > maximum:
        raise ParseError(f"{what}: {value:#x} outside [{minimum:#x}, {maximum:#x}]")
    return value


class ByteReader:
    """Sequential and random-access reader over an immutable byte buffer."""

    __slots__ = ("_data", "_pos")

    def __init__(self, data: BytesLike, offset: int = 0) -> None:
        self._data = as_bytes(data)
        self._pos = 0
        self.seek(offset)

    @property
    def size(self) -> int:
        """Total length of the underlying buffer."""
        return len(self._data)

    def tell(self) -> int:
        """Current read position."""
        return self._pos

    def seek(self, offset: int) -> None:
        """Move to absolute ``offset`` (``0 <= offset <= size``)."""
        check_int(offset, "offset", 0, len(self._data))
        self._pos = offset

    def remaining(self) -> int:
        """Bytes left between the current position and the end of the buffer."""
        return len(self._data) - self._pos

    def _require(self, offset: int, length: int) -> None:
        check_int(offset, "offset", 0, (1 << 64) - 1)
        check_int(length, "length", 0, MAX_INPUT_SIZE)
        if offset + length > len(self._data):
            raise ParseError(
                f"truncated: need {length} byte(s), {max(0, len(self._data) - offset)} available",
                offset,
            )

    def skip(self, length: int) -> None:
        """Advance by ``length`` bytes."""
        self._require(self._pos, length)
        self._pos += length

    def read(self, length: int) -> bytes:
        """Read ``length`` bytes and advance."""
        self._require(self._pos, length)
        start = self._pos
        self._pos += length
        return self._data[start:self._pos]

    def peek_bytes(self, offset: int, length: int) -> bytes:
        """Read ``length`` bytes at absolute ``offset`` without moving."""
        self._require(offset, length)
        return self._data[offset:offset + length]

    def peek_uint(self, offset: int, width: int) -> int:
        """Read an unsigned little-endian integer at absolute ``offset``."""
        if width not in _WIDTHS:
            raise ParseError(f"unsupported integer width {width!r}")
        self._require(offset, width)
        return int.from_bytes(self._data[offset:offset + width], "little")

    def uint(self, width: int) -> int:
        """Read an unsigned little-endian integer of ``width`` bytes and advance."""
        value = self.peek_uint(self._pos, width)
        self._pos += width
        return value

    def u8(self) -> int:
        return self.uint(1)

    def u16(self) -> int:
        return self.uint(2)

    def u32(self) -> int:
        return self.uint(4)

    def u64(self) -> int:
        return self.uint(8)

    def pointer(self, pointer_size: int) -> int:
        """Read a pointer of ``pointer_size`` (4 or 8) bytes and advance."""
        if pointer_size not in (4, 8):
            raise ParseError(f"unsupported pointer size {pointer_size!r}")
        return self.uint(pointer_size)
