"""Exception types raised by the pure-Python core."""

from __future__ import annotations

from typing import Optional

__all__ = ["DriverTriageError", "ParseError"]


class DriverTriageError(Exception):
    """Base class for every error raised by driver_triage."""


class ParseError(DriverTriageError, ValueError):
    """Raised for malformed, truncated, oversized or out-of-range input.

    Every parser in :mod:`driver_triage.core` converts low-level failures into
    this exception so callers never see ``IndexError``, ``struct.error``,
    ``RecursionError`` or ``MemoryError`` from untrusted data.
    """

    def __init__(self, message: str, offset: Optional[int] = None) -> None:
        if offset is not None:
            message = f"{message} (at offset 0x{offset:x})" if offset >= 0 else message
        super().__init__(message)
        self.offset = offset
