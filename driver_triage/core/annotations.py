"""Record of the annotations one analysis run wrote into a database.

The adapter stores this log in the view's metadata so a later run can remove
annotations that no longer apply (and *Remove Annotations* can undo them all).
Parsing is strict: anything malformed raises :class:`ParseError`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Any, List, Tuple

from .errors import ParseError

__all__ = ["AnnotationLog", "LOG_FORMAT", "LOG_VERSION", "MAX_LOG_JSON", "MAX_LOG_ITEMS", "NewerLogError"]

LOG_FORMAT = "driver-triage-annotations"
#: Layout version written by :meth:`AnnotationLog.to_json` (a log without one is version 1).
LOG_VERSION = 1
MAX_LOG_JSON = 16 * 1024 * 1024
MAX_LOG_ITEMS = 200_000
_U64 = (1 << 64) - 1


class NewerLogError(ParseError):
    """The log was written by a newer Driver Triage (a layout this release does not know)."""


@dataclass(frozen=True)
class AnnotationLog:
    #: (address, function start or 0 for a view comment, comment line)
    comments: Tuple[Tuple[int, int, str], ...] = ()
    #: (address, function start)
    highlights: Tuple[Tuple[int, int], ...] = ()
    #: (address, function start or 0, tag type name, "address" | "function" | "data")
    tags: Tuple[Tuple[int, int, str, str], ...] = ()
    #: (function start, name the plugin gave it)
    renames: Tuple[Tuple[int, str], ...] = ()
    #: (instruction address, function start, value, operand index)
    enums: Tuple[Tuple[int, int, int, int], ...] = ()
    #: function comments: (function start, line)
    function_comments: Tuple[Tuple[int, str], ...] = ()
    #: comment lines added on request (*Comment IOCTL Constants Here*): (address, function
    #: start or 0, line).  A re-run never treats them as stale; *Remove Annotations* removes them.
    manual_comments: Tuple[Tuple[int, int, str], ...] = ()

    @property
    def is_empty(self) -> bool:
        return not (self.comments or self.highlights or self.tags or self.renames or self.enums
                    or self.function_comments or self.manual_comments)

    def with_manual_comment(self, address: int, start: int, text: str) -> "AnnotationLog":
        """This log plus one requested comment line (unchanged when already recorded)."""
        entry = (address, start, text)
        if entry in self.manual_comments:
            return self
        return replace(self, manual_comments=self.manual_comments + (entry,))

    def to_json(self) -> str:
        return json.dumps({
            "format": LOG_FORMAT, "version": LOG_VERSION, "comments": [list(c) for c in self.comments],
            "highlights": [list(h) for h in self.highlights], "tags": [list(t) for t in self.tags],
            "renames": [list(r) for r in self.renames], "enums": [list(e) for e in self.enums],
            "function_comments": [list(f) for f in self.function_comments],
            "manual_comments": [list(m) for m in self.manual_comments],
        }, sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, text: Any) -> "AnnotationLog":
        if isinstance(text, (bytes, bytearray)):
            try:
                text = bytes(text).decode("utf-8")
            except UnicodeDecodeError:
                raise ParseError("annotation log is not UTF-8") from None
        if not isinstance(text, str) or len(text) > MAX_LOG_JSON:
            raise ParseError("annotation log must be a JSON string")
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            raise ParseError("annotation log is not valid JSON") from None
        if not isinstance(data, dict) or data.get("format") != LOG_FORMAT:
            raise ParseError("not a driver-triage annotation log")
        version = data.get("version", 1)
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ParseError("annotation log: invalid version")
        if version > LOG_VERSION:
            raise NewerLogError(f"annotation log version {min(version, 1 << 32)} was written by a newer Driver Triage")
        return cls(
            comments=tuple(_rows(data, "comments", ("int", "int", "str"))),  # type: ignore[arg-type]
            highlights=tuple(_rows(data, "highlights", ("int", "int"))),  # type: ignore[arg-type]
            tags=tuple(_rows(data, "tags", ("int", "int", "str", "str"))),  # type: ignore[arg-type]
            renames=tuple(_rows(data, "renames", ("int", "str"))),  # type: ignore[arg-type]
            enums=tuple(_rows(data, "enums", ("int", "int", "int", "int"))),  # type: ignore[arg-type]
            function_comments=tuple(_rows(data, "function_comments", ("int", "str"))),  # type: ignore[arg-type]
            manual_comments=tuple(_rows(data, "manual_comments", ("int", "int", "str"))),  # type: ignore[arg-type]
        )


def _rows(data: dict, key: str, shape: Tuple[str, ...]) -> List[tuple]:
    rows = data.get(key, [])
    if not isinstance(rows, list) or len(rows) > MAX_LOG_ITEMS:
        raise ParseError(f"annotation log: {key} must be a list")
    result = []
    for row in rows:
        if not isinstance(row, list) or len(row) != len(shape):
            raise ParseError(f"annotation log: malformed {key} entry")
        for value, kind in zip(row, shape):
            if kind == "int" and (isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _U64):
                raise ParseError(f"annotation log: bad integer in {key}")
            if kind == "str" and (not isinstance(value, str) or len(value) > 4096):
                raise ParseError(f"annotation log: bad text in {key}")
        result.append(tuple(row))
    return result
