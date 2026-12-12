"""Windows I/O control code (``CTL_CODE``) decoding, encoding and triage heuristics.

Layout of a control code (Microsoft's public "Defining I/O Control Codes" documentation)::

    31     30..16       15..14   13     12..2       1..0
    Common DeviceType   Access   Custom Function    Method

``CTL_CODE(DeviceType, Function, Method, Access)`` is
``(DeviceType << 16) | (Access << 14) | (Function << 2) | Method``.
The *Common* bit (bit 31) marks a vendor-assigned device type (>= 0x8000) and the
*Custom* bit (bit 13) marks a vendor-assigned function code (>= 0x800).

The device-type names (``DEVICE_TYPE_NAMES``, ``DEVICE_TYPE_ALIASES``) and the names of
documented control codes (``KNOWN_IOCTL_NAMES``) come from :mod:`.ioctl_names`, which is
generated from Microsoft's MIT-licensed windows-sys crate (see PROVENANCE.md).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Tuple, Union

from .errors import ParseError
from .ioctl_names import DEVICE_TYPE_ALIASES, DEVICE_TYPE_NAMES, KNOWN_IOCTL_NAMES

__all__ = [
    "METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER",
    "FILE_ANY_ACCESS", "FILE_SPECIAL_ACCESS", "FILE_READ_ACCESS", "FILE_WRITE_ACCESS",
    "COMMON_BIT", "CUSTOM_BIT", "METHOD_NAMES", "ACCESS_NAMES", "DEVICE_TYPE_NAMES",
    "DEVICE_TYPE_ALIASES", "CONFIDENCE_HIGH", "CONFIDENCE_MEDIUM", "CONFIDENCE_LOW",
    "IOCTLInfo", "decode_ioctl", "encode_ioctl", "ctl_code", "device_type_name",
    "method_name", "access_name", "device_type_aliases", "normalize_constant",
    "ioctl_confidence", "is_plausible_ioctl", "parse_ioctl_text", "MAX_IOCTL_TEXT",
    "KNOWN_IOCTL_NAMES", "known_ioctl_names", "known_ioctl_name", "is_known_ioctl", "ioctl_symbol",
    "FILE_DEVICE_UNKNOWN", "SHARED_RANGE_NOTE", "sdk_ioctl_names", "is_standard_range", "heuristic_confidence",
]

METHOD_BUFFERED = 0
METHOD_IN_DIRECT = 1
METHOD_OUT_DIRECT = 2
METHOD_NEITHER = 3

FILE_ANY_ACCESS = 0
FILE_SPECIAL_ACCESS = FILE_ANY_ACCESS
FILE_READ_ACCESS = 0x0001
FILE_WRITE_ACCESS = 0x0002

COMMON_BIT = 0x80000000
CUSTOM_BIT = 0x00002000
#: The device type most third-party drivers use for their private IOCTLs.
FILE_DEVICE_UNKNOWN = 0x0022
#: How the report words an SDK name whose code lies in a range vendors also use.
SHARED_RANGE_NOTE = "possible SDK name (shared/vendor range)"

_MAX_CODE = 0xFFFFFFFF

METHOD_NAMES: Dict[int, str] = {
    METHOD_BUFFERED: "METHOD_BUFFERED",
    METHOD_IN_DIRECT: "METHOD_IN_DIRECT",
    METHOD_OUT_DIRECT: "METHOD_OUT_DIRECT",
    METHOD_NEITHER: "METHOD_NEITHER",
}

ACCESS_NAMES: Dict[int, str] = {
    FILE_ANY_ACCESS: "FILE_ANY_ACCESS",
    FILE_READ_ACCESS: "FILE_READ_ACCESS",
    FILE_WRITE_ACCESS: "FILE_WRITE_ACCESS",
    FILE_READ_ACCESS | FILE_WRITE_ACCESS: "FILE_READ_ACCESS | FILE_WRITE_ACCESS",
}

CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_LOW = "low"

#: Maximum accepted length of user-supplied IOCTL text.
MAX_IOCTL_TEXT = 512


def _build_symbols() -> Mapping[str, int]:
    table: Dict[str, int] = {}
    for value, name in DEVICE_TYPE_NAMES.items():
        table[name] = value
    for value, aliases in DEVICE_TYPE_ALIASES.items():
        for alias in aliases:
            table[alias] = value
    for value, name in METHOD_NAMES.items():
        table[name] = value
    table["METHOD_DIRECT_TO_HARDWARE"] = METHOD_IN_DIRECT
    table["METHOD_DIRECT_FROM_HARDWARE"] = METHOD_OUT_DIRECT
    table["FILE_ANY_ACCESS"] = FILE_ANY_ACCESS
    table["FILE_SPECIAL_ACCESS"] = FILE_SPECIAL_ACCESS
    table["FILE_READ_ACCESS"] = FILE_READ_ACCESS
    table["FILE_WRITE_ACCESS"] = FILE_WRITE_ACCESS
    table["FILE_READ_DATA"] = 0x0001
    table["FILE_WRITE_DATA"] = 0x0002
    return MappingProxyType(table)


_SYMBOLS = _build_symbols()


def _check_field(value: object, what: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"{what}: expected int, got {type(value).__name__}")
    if value < 0 or value > maximum:
        raise ParseError(f"{what}: {value:#x} outside [0, {maximum:#x}]")
    return value


def device_type_name(device_type: int) -> str:
    """Return the SDK name for ``device_type`` or a descriptive placeholder."""
    _check_field(device_type, "device_type", 0xFFFF)
    name = DEVICE_TYPE_NAMES.get(device_type)
    if name is not None:
        return name
    aliases = DEVICE_TYPE_ALIASES.get(device_type)
    if aliases:
        return aliases[0]
    if device_type >= 0x8000:
        return f"VENDOR_0x{device_type:04X}"
    return f"UNRECOGNIZED_0x{device_type:04X}"


def device_type_aliases(device_type: int) -> Tuple[str, ...]:
    """Alternative SDK spellings for ``device_type`` (may be empty)."""
    _check_field(device_type, "device_type", 0xFFFF)
    return DEVICE_TYPE_ALIASES.get(device_type, ())


def method_name(method: int) -> str:
    return METHOD_NAMES[_check_field(method, "method", 3)]


def access_name(access: int) -> str:
    return ACCESS_NAMES[_check_field(access, "access", 3)]


@dataclass(frozen=True)
class IOCTLInfo:
    """Decoded fields of a 32-bit I/O control code."""

    device_type: int
    function: int
    method: int
    access: int
    device_name: str
    method_name: str
    access_name: str

    def __post_init__(self) -> None:
        _check_field(self.device_type, "device_type", 0xFFFF)
        _check_field(self.function, "function", 0xFFF)
        _check_field(self.method, "method", 3)
        _check_field(self.access, "access", 3)
        for field_name in ("device_name", "method_name", "access_name"):
            if not isinstance(getattr(self, field_name), str):
                raise ParseError(f"{field_name}: expected str")

    @property
    def code(self) -> int:
        """The encoded 32-bit control code."""
        return (self.device_type << 16) | (self.access << 14) | (self.function << 2) | self.method

    @property
    def is_vendor_device(self) -> bool:
        """``True`` when the Common bit is set (device type >= 0x8000)."""
        return self.device_type >= 0x8000

    @property
    def is_vendor_function(self) -> bool:
        """``True`` when the Custom bit is set (function code >= 0x800)."""
        return self.function >= 0x800

    @property
    def is_method_neither(self) -> bool:
        return self.method == METHOD_NEITHER

    @property
    def is_direct(self) -> bool:
        return self.method in (METHOD_IN_DIRECT, METHOD_OUT_DIRECT)

    @property
    def is_any_access(self) -> bool:
        return self.access == FILE_ANY_ACCESS

    def ctl_code_expression(self) -> str:
        """Render as a ``CTL_CODE(...)`` expression that :func:`parse_ioctl_text` accepts."""
        if self.device_type in DEVICE_TYPE_NAMES or self.device_type in DEVICE_TYPE_ALIASES:
            device = self.device_name
        else:
            device = f"0x{self.device_type:04X}"
        return f"CTL_CODE({device}, 0x{self.function:03X}, {self.method_name}, {self.access_name})"

    def summary(self) -> str:
        return f"0x{self.code:08X} = {self.ctl_code_expression()}"

    @property
    def is_standard_range(self) -> bool:
        """``True`` when the code lies in the range Microsoft reserves for itself: a
        Microsoft device type other than ``FILE_DEVICE_UNKNOWN`` and a Microsoft
        function code.  Codes outside it are also used by vendor drivers, so an SDK
        name there is only a possibility."""
        return _standard_fields(self.device_type, self.function)

    @property
    def sdk_names(self) -> Tuple[str, ...]:
        """Every SDK/WDK macro name defining this code, whatever its range."""
        return KNOWN_IOCTL_NAMES.get(self.code, ())

    @property
    def known_names(self) -> Tuple[str, ...]:
        """SDK/WDK names of a documented Microsoft code (empty for vendor and shared-range codes)."""
        return self.sdk_names if self.is_standard_range else ()

    @property
    def possible_names(self) -> Tuple[str, ...]:
        """SDK/WDK names of a code in a shared/vendor range (``FILE_DEVICE_UNKNOWN``, a
        vendor device type or a Custom function code), where a vendor code may collide."""
        return () if self.is_standard_range else self.sdk_names

    @property
    def is_known(self) -> bool:
        """``True`` for a documented Microsoft IOCTL/FSCTL code in the Microsoft range."""
        return bool(self.known_names)

    def label(self) -> str:
        """``summary()`` plus the SDK name when the code is well known (marked as a
        possibility when the code lies in a shared/vendor range)."""
        names = self.sdk_names
        if not names:
            return self.summary()
        extra = f" (+{len(names) - 1})" if len(names) > 1 else ""
        prefix = "" if self.is_standard_range else f"{SHARED_RANGE_NOTE}: "
        return f"{self.summary()} [{prefix}{names[0]}{extra}]"


def encode_ioctl(device_type: int, function: int, method: int, access: int) -> int:
    """Encode fields exactly like the ``CTL_CODE`` macro (with strict range checks)."""
    _check_field(device_type, "device_type", 0xFFFF)
    _check_field(function, "function", 0xFFF)
    _check_field(method, "method", 3)
    _check_field(access, "access", 3)
    return (device_type << 16) | (access << 14) | (function << 2) | method


ctl_code = encode_ioctl


def decode_ioctl(code: int) -> IOCTLInfo:
    """Decode a 32-bit control code into its ``CTL_CODE`` fields.

    Raises :class:`ParseError` for non-integers and values outside ``0..0xFFFFFFFF``.
    """
    _check_field(code, "ioctl code", _MAX_CODE)
    device_type = code >> 16
    access = (code >> 14) & 3
    function = (code >> 2) & 0xFFF
    method = code & 3
    return IOCTLInfo(
        device_type=device_type,
        function=function,
        method=method,
        access=access,
        device_name=device_type_name(device_type),
        method_name=METHOD_NAMES[method],
        access_name=ACCESS_NAMES[access],
    )


def normalize_constant(value: object, size: int = 0) -> Optional[int]:
    """Map an IL constant to an unsigned 32-bit value, or ``None`` if it cannot be one.

    Handles sign-extended representations (``-0x63BF1C00`` or
    ``0xFFFFFFFF9C40E400`` both become ``0x9C40E400``).  Operand sizes below four
    bytes cannot hold a control code.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        size = 0
    if 0 < size < 4:
        return None
    if 0 <= value <= _MAX_CODE:
        return value
    if -0x80000000 <= value < 0:
        return value & _MAX_CODE
    if 0xFFFFFFFF80000000 <= value <= 0xFFFFFFFFFFFFFFFF:
        return value & _MAX_CODE
    return None


def _looks_like_status(code: int) -> bool:
    # NTSTATUS: severity nibble 4/8/C, Customer and N bits clear, small facility, Custom bit clear.
    if (code >> 28) in (0x4, 0x8, 0xC) and ((code >> 16) & 0x0FFF) <= 0xFF and not code & CUSTOM_BIT:
        return True
    # HRESULT_FROM_WIN32 values (0x8007xxxx) are far more common than a vendor device type 0x8007.
    return code >> 16 == 0x8007


def ioctl_confidence(code: object) -> Optional[str]:
    """Heuristic confidence that an arbitrary constant is an I/O control code.

    * ``"high"``   - known or vendor device type and a vendor (Custom) function code.
    * ``"medium"`` - known or vendor device type with a Microsoft-range function code.
    * ``"low"``    - structurally possible only (unassigned device type, NTSTATUS/HRESULT-
      like value, a value whose low 16 bits are all zero, or function code 0 on a
      Microsoft device type, which is typical of version numbers and flag words).
    * ``None``     - cannot be a useful control code (zero/0xFFFF device type, not 32-bit).
    """
    if isinstance(code, bool) or not isinstance(code, int) or not 0 <= code <= _MAX_CODE:
        return None
    device_type = code >> 16
    if device_type in (0, 0xFFFF):
        return None
    known = device_type in DEVICE_TYPE_NAMES or device_type in DEVICE_TYPE_ALIASES
    vendor = device_type >= 0x8000
    if code & 0xFFFF == 0:
        return CONFIDENCE_LOW if known or vendor else None
    if not (known or vendor):
        return CONFIDENCE_LOW
    if vendor and _looks_like_status(code):
        return CONFIDENCE_LOW
    if not vendor and (code >> 2) & 0xFFF == 0:
        return CONFIDENCE_LOW
    return CONFIDENCE_HIGH if code & CUSTOM_BIT else CONFIDENCE_MEDIUM


def is_plausible_ioctl(code: object, strict: bool = True, *, corroborated: bool = False) -> bool:
    """``True`` if ``code`` passes the IOCTL filter.

    ``strict`` keeps high/medium confidence values only.  A documented Microsoft code
    with a low-confidence shape (``IOCTL_DISK_GET_DRIVE_GEOMETRY`` is ``0x00070000``)
    is kept as well when the caller has independent evidence that the value is a
    control code (``corroborated``: it is compared with ``IoControlCode`` or comes
    from a dispatch table such a comparison reads).  Without that evidence such a
    value is as likely a flag word or a size (``x == 0x10000``) and is dropped.
    """
    confidence = ioctl_confidence(code)
    if confidence is None:
        return False
    if strict:
        return confidence in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM) or (corroborated and is_known_ioctl(code))
    return True


def heuristic_confidence(code: object) -> Optional[str]:
    """Confidence for a constant with no ``IoControlCode`` data flow behind it.

    :func:`ioctl_confidence`, raised from medium to high for a documented code in
    the Microsoft range.  Low-confidence shapes stay low even when the value
    happens to be a documented code (``0x00010000`` is ``IOCTL_BEEP_SET`` but far
    more often a flag or a size), and shared/vendor-range names never raise it.
    """
    confidence = ioctl_confidence(code)
    if confidence == CONFIDENCE_MEDIUM and is_known_ioctl(code):
        return CONFIDENCE_HIGH
    return confidence


def _standard_fields(device_type: int, function: int) -> bool:
    return device_type < 0x8000 and device_type != FILE_DEVICE_UNKNOWN and function < 0x800


def is_standard_range(code: object) -> bool:
    """``True`` for a 32-bit code in the Microsoft-reserved range (see
    :attr:`IOCTLInfo.is_standard_range`); ``False`` for anything else."""
    if isinstance(code, bool) or not isinstance(code, int) or not 0 <= code <= _MAX_CODE:
        return False
    return _standard_fields(code >> 16, (code >> 2) & 0xFFF)


def sdk_ioctl_names(code: object) -> Tuple[str, ...]:
    """Every SDK/WDK macro name of ``code``, including shared/vendor-range codes."""
    if isinstance(code, bool) or not isinstance(code, int):
        return ()
    return KNOWN_IOCTL_NAMES.get(code, ())


def known_ioctl_names(code: object) -> Tuple[str, ...]:
    """SDK/WDK macro names of a documented Microsoft code (empty tuple when unknown,
    not an int, or in a shared/vendor range where the name is only a possibility)."""
    return sdk_ioctl_names(code) if is_standard_range(code) else ()


def known_ioctl_name(code: object) -> Optional[str]:
    names = known_ioctl_names(code)
    return names[0] if names else None


def is_known_ioctl(code: object) -> bool:
    return bool(known_ioctl_names(code))


_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def ioctl_symbol(code: int) -> str:
    """C identifier for ``code``: its SDK name, or ``IOCTL_<CODE>`` for vendor and
    shared-range codes (a vendor ``0x00220030`` is not ``IOCTL_USBPRINT_GET_LPT_STATUS``)."""
    _check_field(code, "ioctl code", _MAX_CODE)
    name = known_ioctl_name(code)
    if name is not None and _SYMBOL_RE.match(name):
        return name
    return f"IOCTL_{code:08X}"


# --------------------------------------------------------------------------- text parsing

_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<hex>0[xX][0-9A-Fa-f]+)(?P<hsuf>[uUlL]{0,3})(?![0-9A-Za-z_])"
    r"|(?P<hhex>[0-9][0-9A-Fa-f]*[hH])(?![0-9A-Za-z_])"
    r"|(?P<dec>[0-9]+)(?P<dsuf>[uUlL]{0,3})(?![0-9A-Za-z_])"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<punct>[(),|+])"
    r")"
)
_MAX_TOKENS = 128
_MAX_DIGITS = 20
_MAX_PAREN_DEPTH = 8


def _tokenize(text: str) -> List[Tuple[str, Union[int, str]]]:
    tokens: List[Tuple[str, Union[int, str]]] = []
    pos = 0
    length = len(text)
    while pos < length:
        if text[pos:].strip() == "":
            break
        match = _TOKEN_RE.match(text, pos)
        if match is None or match.end() == pos:
            raise ParseError(f"unexpected character {text[pos:pos + 1]!r}", pos)
        pos = match.end()
        if len(tokens) >= _MAX_TOKENS:
            raise ParseError("expression too long")
        if match.group("hex") is not None:
            digits = match.group("hex")[2:]
            if len(digits) > _MAX_DIGITS:
                raise ParseError("number too large")
            tokens.append(("num", int(digits, 16)))
        elif match.group("hhex") is not None:
            digits = match.group("hhex")[:-1]
            if len(digits) > _MAX_DIGITS:
                raise ParseError("number too large")
            tokens.append(("num", int(digits, 16)))
        elif match.group("dec") is not None:
            digits = match.group("dec")
            if len(digits) > _MAX_DIGITS:
                raise ParseError("number too large")
            tokens.append(("num", int(digits, 10)))
        elif match.group("ident") is not None:
            tokens.append(("ident", match.group("ident")))
        else:
            tokens.append(("punct", match.group("punct")))
    return tokens


class _ExprParser:
    """Tiny recursive-descent evaluator for ``a | b + c`` and ``CTL_CODE(...)``."""

    def __init__(self, tokens: List[Tuple[str, Union[int, str]]]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> Optional[Tuple[str, Union[int, str]]]:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _take(self) -> Tuple[str, Union[int, str]]:
        token = self._peek()
        if token is None:
            raise ParseError("unexpected end of input")
        self._pos += 1
        return token

    def _expect(self, punct: str) -> None:
        kind, value = self._take()
        if kind != "punct" or value != punct:
            raise ParseError(f"expected {punct!r}")

    def at_end(self) -> bool:
        return self._pos >= len(self._tokens)

    def expression(self, depth: int = 0) -> int:
        if depth > _MAX_PAREN_DEPTH:
            raise ParseError("expression nested too deeply")
        value = self._term(depth)
        while True:
            token = self._peek()
            if token is None or token[0] != "punct" or token[1] not in ("|", "+"):
                return value
            self._pos += 1
            rhs = self._term(depth)
            value = value | rhs if token[1] == "|" else value + rhs
            if value > _MAX_CODE:
                raise ParseError("value exceeds 32 bits")

    def _term(self, depth: int) -> int:
        kind, value = self._take()
        if kind == "num":
            assert isinstance(value, int)
            if value > _MAX_CODE:
                raise ParseError("value exceeds 32 bits")
            return value
        if kind == "punct" and value == "(":
            inner = self.expression(depth + 1)
            self._expect(")")
            return inner
        if kind == "ident":
            assert isinstance(value, str)
            upper = value.upper()
            if upper == "CTL_CODE":
                return self._ctl_code(depth)
            if upper in _SYMBOLS:
                return _SYMBOLS[upper]
            raise ParseError(f"unknown identifier {value[:64]!r}")
        raise ParseError(f"unexpected token {value!r}")

    def _ctl_code(self, depth: int) -> int:
        self._expect("(")
        args = []
        for index in range(4):
            if index:
                self._expect(",")
            args.append(self.expression(depth + 1))
        self._expect(")")
        return encode_ioctl(*args)


def parse_ioctl_text(text: Union[str, bytes, bytearray]) -> int:
    """Parse user input such as ``0x222003``, ``222003h``, ``2236419`` or
    ``CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)``.

    Only literals, SDK symbol names, ``|``, ``+`` and parentheses are understood;
    nothing is evaluated as code.  Raises :class:`ParseError` on any problem.
    """
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_IOCTL_TEXT:
            raise ParseError("input too long")
        try:
            text = bytes(text).decode("ascii")
        except UnicodeDecodeError:
            raise ParseError("input is not ASCII") from None
    if not isinstance(text, str):
        raise ParseError(f"expected text, got {type(text).__name__}")
    if len(text) > MAX_IOCTL_TEXT:
        raise ParseError("input too long")
    stripped = text.strip()
    if not stripped:
        raise ParseError("empty input")
    if not stripped.isascii():
        raise ParseError("input is not ASCII")
    parser = _ExprParser(_tokenize(stripped))
    value = parser.expression()
    if not parser.at_end():
        raise ParseError("unexpected trailing input")
    return _check_field(value, "ioctl code", _MAX_CODE)
