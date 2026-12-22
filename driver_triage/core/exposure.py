"""How a driver exposes its device objects to callers.

* :func:`scan_device_setup` finds ``IoCreateDevice``/``IoCreateDeviceSecure``/
  ``WdmlibIoCreateDeviceSecure``, ``IoCreateSymbolicLink``,
  ``IoRegisterDeviceInterface`` and the KMDF equivalents in one function and
  resolves their constant arguments and ``UNICODE_STRING`` arguments (built by
  ``RtlInitUnicodeString(&us, L"...")``, by stores into a stack
  ``UNICODE_STRING`` or passed as a static ``UNICODE_STRING``).
* :func:`decode_utf16z` / :func:`parse_unicode_string` decode the strings.
* :func:`assess_sddl` rates an SDDL string by what non-administrators may do.
* :func:`assess_exposure` combines everything into a :class:`DeviceExposure`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .errors import ParseError
from .flow import normalize_import_name
from .il import CALL_OPS, ILExpr, ILFunction, ILVar, const_value, decompose_address, strip_wrappers, var_of
from .reader import ByteReader, as_bytes

__all__ = [
    "StringRef", "DeviceCall", "DeviceScan", "scan_device_setup", "decode_utf16z", "parse_unicode_string",
    "SddlAssessment", "assess_sddl", "DeviceExposure", "assess_exposure", "FILE_DEVICE_SECURE_OPEN",
    "DEVICE_APIS", "user_mode_path", "SECURITY_APPLYING_ROUTINES", "MAX_STRING_CHARS", "MAX_EXPOSURE_ITEMS",
    "MAX_EXPOSURE_REASONS",
    "EXPOSURE_WORLD", "EXPOSURE_RESTRICTED", "EXPOSURE_UNKNOWN", "EXPOSURE_NONE",
]

FILE_DEVICE_SECURE_OPEN = 0x00000100
MAX_STRING_CHARS = 512
#: Most names/links/SDDL strings (and reasons) a :class:`DeviceExposure` keeps; a stored report allows no more.
MAX_EXPOSURE_ITEMS = 64
MAX_EXPOSURE_REASONS = 16
EXPOSURE_WORLD = "world"
EXPOSURE_RESTRICTED = "restricted"
EXPOSURE_UNKNOWN = "unknown"
EXPOSURE_NONE = "none"

#: api -> argument roles (index of name, type, characteristics, exclusive, sddl, link, target).
DEVICE_APIS: Mapping[str, Mapping[str, int]] = {
    "IoCreateDevice": {"name": 2, "type": 3, "characteristics": 4, "exclusive": 5},
    "IoCreateDeviceSecure": {"name": 2, "type": 3, "characteristics": 4, "exclusive": 5, "sddl": 6},
    "WdmlibIoCreateDeviceSecure": {"name": 2, "type": 3, "characteristics": 4, "exclusive": 5, "sddl": 6},
    "IoCreateSymbolicLink": {"link": 0, "target": 1},
    "IoCreateUnprotectedSymbolicLink": {"link": 0, "target": 1},
    "IoRegisterDeviceInterface": {},
    # KMDF (parameter 0 is WdfDriverGlobals)
    "WdfDeviceInitAssignName": {"name": 2},
    "WdfDeviceInitAssignSDDLString": {"sddl": 2},
    "WdfControlDeviceInitAllocate": {"sddl": 2},
    "WdfDeviceCreateSymbolicLink": {"link": 2},
    "WdfDeviceCreateDeviceInterface": {},
    "WdfDeviceInitSetCharacteristics": {"characteristics": 2},
    "WdfDeviceInitSetExclusive": {"exclusive": 2},
    "WdfDeviceInitSetDeviceType": {"type": 2},
}
#: Imports that apply a security descriptor after the device was created.
SECURITY_APPLYING_ROUTINES = frozenset({
    "ObSetSecurityObjectByPointer", "ZwSetSecurityObject", "NtSetSecurityObject", "SeSetSecurityDescriptorInfo",
    "SeSetSecurityDescriptorInfoEx", "IoSetDeviceInterfacePropertyData",
})
_INIT_STRING = frozenset({"RtlInitUnicodeString", "RtlInitUnicodeStringEx"})


@dataclass(frozen=True)
class StringRef:
    """``kind`` is ``"wchar"`` (address of a NUL-terminated UTF-16 buffer) or
    ``"unicode_string"`` (address of a ``UNICODE_STRING`` structure)."""

    kind: str
    address: int


@dataclass(frozen=True)
class DeviceCall:
    api: str
    address: int
    function: int
    strings: Tuple[Tuple[str, StringRef], ...] = ()  # role -> reference
    values: Tuple[Tuple[str, int], ...] = ()          # role -> constant

    def value(self, role: str) -> Optional[int]:
        for key, value in self.values:
            if key == role:
                return value
        return None

    def string(self, role: str) -> Optional[StringRef]:
        for key, ref in self.strings:
            if key == role:
                return ref
        return None


_MAX_SCAN_STATEMENTS = 250_000
_MAX_DEVICE_CALLS = 256


@dataclass(frozen=True)
class DeviceScan:
    calls: Tuple[DeviceCall, ...] = ()
    #: every string handed to ``RtlInitUnicodeString`` in the function
    init_strings: Tuple[StringRef, ...] = ()
    applies_security: bool = False
    #: statements past the scan cap that were not read
    skipped_statements: int = 0
    #: device calls refused because ``calls`` reached its cap
    dropped_calls: int = 0


def _name_of(node: Any) -> str:
    node = strip_wrappers(node)
    if not isinstance(node, ILExpr):
        return ""
    name = normalize_import_name(node.get("name"))
    if name:
        return name
    if node.op in ("LOAD", "LOAD_STRUCT"):
        split = decompose_address(node.get("src"))
        if split is not None and split[1] == 0 and isinstance(split[0], ILExpr):
            return normalize_import_name(split[0].get("name"))
    return ""


def scan_device_setup(fn: ILFunction, pointer_size: int = 8, wdf_calls: Optional[Mapping[int, str]] = None
                      ) -> DeviceScan:
    """Device-creation calls in ``fn`` (MLIL statements in program order).

    ``wdf_calls`` maps call addresses to resolved KMDF function names.
    """
    if not isinstance(fn, ILFunction):
        raise TypeError("expected ILFunction")
    if pointer_size not in (4, 8) or isinstance(pointer_size, bool):
        raise ParseError(f"unsupported pointer size {pointer_size!r}")
    buffer_offset = 8 if pointer_size == 8 else 4
    wdf = dict(wdf_calls or {})
    consts: Dict[str, int] = {}
    addr_vars: Dict[str, int] = {}
    stack_strings: Dict[int, int] = {}   # UNICODE_STRING stack offset -> wchar buffer
    stack_consts: Dict[int, int] = {}    # stack offset -> constant stored there
    global_strings: Dict[int, int] = {}  # global UNICODE_STRING -> wchar buffer
    calls: List[DeviceCall] = []
    init: List[StringRef] = []
    applies = False
    dropped = 0

    def stack_of(expr: Any) -> Optional[int]:
        expr = strip_wrappers(expr)
        if isinstance(expr, ILExpr) and expr.op in ("ADDRESS_OF", "ADDRESS_OF_FIELD"):
            var = expr.get("src")
            extra = expr.get("offset", 0) if expr.op == "ADDRESS_OF_FIELD" else 0
            if isinstance(var, ILVar) and var.kind == "stack" and isinstance(extra, int) and not isinstance(extra, bool):
                return var.storage + extra
            return None
        var = var_of(expr)
        if var is not None:
            return addr_vars.get(var.ident)
        return None

    def constant(expr: Any) -> Optional[int]:
        expr = strip_wrappers(expr)
        value = const_value(expr)
        if value is not None:
            return value
        var = var_of(expr)
        return consts.get(var.ident) if var is not None else None

    def string_ref(expr: Any) -> Optional[StringRef]:
        slot = stack_of(expr)
        if slot is not None:
            if slot in stack_strings:
                return StringRef("wchar", stack_strings[slot])
            buffer = stack_consts.get(slot + buffer_offset)
            return StringRef("wchar", buffer) if buffer else None
        address = constant(expr)
        if address is None or address < 0x10000:
            return None
        if address in global_strings:
            return StringRef("wchar", global_strings[address])
        return StringRef("unicode_string", address)

    for stmt in fn.body[:_MAX_SCAN_STATEMENTS]:
        op = stmt.op
        if op in ("SET_VAR", "SET_VAR_FIELD"):
            dest, src = stmt.get("dest"), stmt.get("src")
            if not isinstance(dest, ILVar):
                continue
            value = constant(src) if op == "SET_VAR" else None
            if dest.kind == "stack":
                extra = stmt.get("offset", 0) if op == "SET_VAR_FIELD" else 0
                if isinstance(extra, int) and not isinstance(extra, bool):
                    slot = dest.storage + extra
                    stored = constant(src)
                    if stored is None:
                        stack_consts.pop(slot, None)
                    else:
                        stack_consts[slot] = stored
                    stack_strings.pop(slot, None)
            consts.pop(dest.ident, None)
            addr_vars.pop(dest.ident, None)
            if op == "SET_VAR":
                pointer = stack_of(src)
                if pointer is not None:
                    addr_vars[dest.ident] = pointer
                elif value is not None:
                    consts[dest.ident] = value
            continue
        if op in ("STORE", "STORE_STRUCT"):
            address = stmt.get("dest")
            split = decompose_address(address)
            extra = stmt.get("offset", 0) if op == "STORE_STRUCT" else 0
            if split is not None and isinstance(extra, int) and not isinstance(extra, bool):
                slot = stack_of(split[0])
                if slot is not None:
                    stored = constant(stmt.get("src"))
                    key = slot + split[1] + extra
                    if stored is None:
                        stack_consts.pop(key, None)
                    else:
                        stack_consts[key] = stored
            continue
        if op not in CALL_OPS:
            output = stmt.get("output")
            for var in output if isinstance(output, tuple) else ():
                if isinstance(var, ILVar):
                    consts.pop(var.ident, None)
                    addr_vars.pop(var.ident, None)
            continue
        params = stmt.get("params")
        params = params if isinstance(params, tuple) else ()
        name = wdf.get(stmt.address) or _name_of(stmt.get("dest"))
        if name in SECURITY_APPLYING_ROUTINES:
            applies = True
        if name in _INIT_STRING and len(params) >= 2:
            buffer = constant(params[1])
            if buffer is not None and buffer >= 0x10000:
                init.append(StringRef("wchar", buffer))
                slot = stack_of(params[0])
                if slot is not None:
                    stack_strings[slot] = buffer
                else:
                    target = constant(params[0])
                    if target is not None and target >= 0x10000:
                        global_strings[target] = buffer
        roles = DEVICE_APIS.get(name)
        if roles is not None and len(calls) >= _MAX_DEVICE_CALLS:
            dropped += 1
        elif roles is not None:
            strings: List[Tuple[str, StringRef]] = []
            values: List[Tuple[str, int]] = []
            for role, index in sorted(roles.items(), key=lambda item: item[1]):
                if index >= len(params):
                    continue
                if role in ("name", "sddl", "link", "target"):
                    ref = string_ref(params[index])
                    if ref is not None:
                        strings.append((role, ref))
                else:
                    value = constant(params[index])
                    if value is not None:
                        values.append((role, value & 0xFFFFFFFF))
            calls.append(DeviceCall(name, stmt.address, fn.start, tuple(strings), tuple(values)))
        output = stmt.get("output")
        for var in output if isinstance(output, tuple) else ():
            if isinstance(var, ILVar):
                consts.pop(var.ident, None)
                addr_vars.pop(var.ident, None)
    return DeviceScan(tuple(calls), tuple(init), applies, max(0, len(fn.body) - _MAX_SCAN_STATEMENTS), dropped)


# ------------------------------------------------------------------------ strings


def decode_utf16z(data: Any, max_chars: int = MAX_STRING_CHARS) -> str:
    """Decode a NUL-terminated UTF-16LE string (at most ``max_chars`` characters).

    Raises :class:`ParseError` when there is no terminator within the limit, the
    text is not valid UTF-16 or contains control characters.
    """
    blob = as_bytes(data)
    if not isinstance(max_chars, int) or isinstance(max_chars, bool) or not 1 <= max_chars <= 32768:
        raise ParseError("max_chars out of range")
    limit = min(len(blob) - len(blob) % 2, max_chars * 2 + 2)
    for index in range(0, limit, 2):
        if blob[index] == 0 and blob[index + 1] == 0:
            return _clean(blob[:index])
    raise ParseError("unterminated or too long UTF-16 string")


def _clean(raw: bytes) -> str:
    try:
        text = raw.decode("utf-16-le")
    except UnicodeDecodeError:
        raise ParseError("invalid UTF-16 string") from None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise ParseError("string contains control characters")
    return text


def parse_unicode_string(data: Any, pointer_size: int = 8) -> Tuple[int, int]:
    """``(Length, Buffer)`` of a ``UNICODE_STRING`` (``USHORT Length, MaximumLength; PWSTR Buffer``)."""
    if pointer_size not in (4, 8) or isinstance(pointer_size, bool):
        raise ParseError(f"unsupported pointer size {pointer_size!r}")
    reader = ByteReader(data)
    length = reader.peek_uint(0, 2)
    maximum = reader.peek_uint(2, 2)
    buffer = reader.peek_uint(pointer_size, pointer_size)
    if length % 2 or (maximum and length > maximum) or length > MAX_STRING_CHARS * 2:
        raise ParseError("implausible UNICODE_STRING lengths")
    return length, buffer


def decode_counted(data: Any, length: int) -> str:
    """Decode ``length`` bytes of UTF-16LE (a ``UNICODE_STRING`` buffer)."""
    blob = as_bytes(data)
    if length % 2 or length < 0 or length > len(blob):
        raise ParseError("string length exceeds the data")
    return _clean(blob[:length])


def user_mode_path(link: str) -> Optional[str]:
    r"""``\DosDevices\X`` / ``\??\X`` / ``\GLOBAL??\X`` -> ``\\.\X`` (``None`` otherwise)."""
    if not isinstance(link, str):
        return None
    lowered = link.lower()
    for prefix in ("\\dosdevices\\global\\", "\\dosdevices\\", "\\??\\global\\", "\\??\\", "\\global??\\"):
        if lowered.startswith(prefix) and len(link) > len(prefix):
            return "\\\\.\\" + link[len(prefix):]
    return None


# ------------------------------------------------------------------------ SDDL

_ACE_RE = re.compile(r"\(([^()]*)\)")
#: SID strings of principals that ordinary (non-administrator) users belong to.
_LOW_PRIVILEGE_SIDS = frozenset({
    "WD", "AU", "BU", "IU", "AN", "BG", "NU", "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-5-7",
    "S-1-5-32-546", "S-1-5-2",
})
_WRITE_RIGHTS = ("GA", "GW", "FA", "FW", "WD", "WP", "SD", "WO", "DC", "CC")
_READ_RIGHTS = ("GR", "FR", "RC", "RP", "LC", "GX", "FX")
_MASK_WRITE = 0x40000000 | 0x10000000 | 0x0002 | 0x0004 | 0x0010 | 0x0100 | 0x00040000 | 0x00080000 | 0x00010000
_MASK_READ = 0x80000000 | 0x20000000 | 0x0001 | 0x0008 | 0x0080 | 0x00020000 | 0x00100000 | 0x0020


@dataclass(frozen=True)
class SddlAssessment:
    #: ``"none"`` | ``"read"`` | ``"write"`` - what low-privileged principals are granted
    low_privilege_access: str
    principals: Tuple[str, ...] = ()
    #: ``True`` when the string has a DACL at all (``D:``)
    has_dacl: bool = True


def _rights(text: str) -> Tuple[bool, bool]:
    text = text.strip().upper()
    if text.startswith("0X"):
        try:
            mask = int(text, 16)
        except ValueError:
            return False, False
        return bool(mask & _MASK_WRITE), bool(mask & (_MASK_READ | _MASK_WRITE))
    tokens = [text[i:i + 2] for i in range(0, len(text) - len(text) % 2, 2)]
    write = any(t in _WRITE_RIGHTS for t in tokens)
    read = write or any(t in _READ_RIGHTS for t in tokens)
    return write, read


def assess_sddl(sddl: str) -> SddlAssessment:
    """Rate the DACL of ``sddl`` by the access granted to low-privileged principals
    (Everyone, Authenticated Users, Users, Interactive, Anonymous, Guests, Network).

    Raises :class:`ParseError` for non-strings and oversized input.  A string
    without a ``D:`` part grants nothing explicit (``has_dacl`` is ``False``).
    """
    if not isinstance(sddl, str) or len(sddl) > 4096:
        raise ParseError("SDDL must be a string of at most 4096 characters")
    text = sddl.strip()
    upper = text.upper()
    dacl_at = upper.find("D:")
    if dacl_at < 0:
        return SddlAssessment("none", (), has_dacl=False)
    sacl_at = upper.find("S:", dacl_at + 2)
    dacl = text[dacl_at + 2: sacl_at if sacl_at >= 0 else len(text)]
    level = 0
    principals: List[str] = []
    for match in _ACE_RE.finditer(dacl):
        parts = match.group(1).split(";")
        if len(parts) < 6:
            continue
        ace_type, rights, sid = parts[0].strip().upper(), parts[2], parts[5].strip().upper()
        if ace_type not in ("A", "OA") or sid not in _LOW_PRIVILEGE_SIDS:
            continue
        write, read = _rights(rights)
        if write or read:
            principals.append(sid)
            level = max(level, 2 if write else 1)
    return SddlAssessment(("none", "read", "write")[level], tuple(dict.fromkeys(principals)))


# ------------------------------------------------------------------------ verdict


@dataclass(frozen=True)
class DeviceExposure:
    """Device names, links and the access verdict for the IOCTL interface."""

    level: str = EXPOSURE_UNKNOWN  # world | restricted | unknown | none
    devices: Tuple[str, ...] = ()
    links: Tuple[str, ...] = ()
    user_paths: Tuple[str, ...] = ()
    sddl: Tuple[str, ...] = ()
    interfaces: int = 0
    missing_secure_open: Tuple[str, ...] = ()  # device names created without FILE_DEVICE_SECURE_OPEN
    exclusive: Optional[bool] = None
    default_security: bool = False  # named WDM device without an explicit security descriptor
    world_sddl: Tuple[str, ...] = ()
    reasons: Tuple[str, ...] = field(default=())
    #: ``(list name, full count)`` of every list cut to :data:`MAX_EXPOSURE_ITEMS` (or the reasons to
    #: :data:`MAX_EXPOSURE_REASONS`); not stored in a report, the analysis notes it there instead
    omitted: Tuple[Tuple[str, int], ...] = field(default=(), compare=False)

    @property
    def is_empty(self) -> bool:
        return not (self.devices or self.links or self.sddl or self.interfaces or self.missing_secure_open)


def assess_exposure(
    calls: Sequence[DeviceCall],
    strings: Mapping[Tuple[str, int], str],
    *,
    applies_security: bool = False,
    framework: str = "wdm",
) -> DeviceExposure:
    """Combine resolved device calls (``strings`` maps ``(kind, address)`` of each
    :class:`StringRef` to its decoded text) into a :class:`DeviceExposure`."""
    devices: List[str] = []
    links: List[str] = []
    sddls: List[str] = []
    world: List[str] = []
    missing: List[str] = []
    reasons: List[str] = []
    interfaces = 0
    exclusive: Optional[bool] = None
    named_plain = False
    any_sddl_call = False
    unparsable = False

    def text(call: DeviceCall, role: str) -> Optional[str]:
        ref = call.string(role)
        if ref is None:
            return None
        return strings.get((ref.kind, ref.address))

    for call in calls:
        name = text(call, "name")
        if name and name not in devices:
            devices.append(name)
        link = text(call, "link")
        if link and link not in links:
            links.append(link)
        sddl = text(call, "sddl")
        if call.api in ("IoCreateDeviceSecure", "WdmlibIoCreateDeviceSecure", "WdfDeviceInitAssignSDDLString",
                        "WdfControlDeviceInitAllocate"):
            any_sddl_call = True
        if sddl and sddl not in sddls:
            sddls.append(sddl)
            try:
                verdict = assess_sddl(sddl)
            except ParseError:
                verdict = None
                unparsable = True
            if verdict is not None and verdict.low_privilege_access != "none":
                world.append(sddl)
        if call.api in ("IoRegisterDeviceInterface", "WdfDeviceCreateDeviceInterface"):
            interfaces += 1
        characteristics = call.value("characteristics")
        if (call.api in ("IoCreateDevice", "IoCreateDeviceSecure", "WdmlibIoCreateDeviceSecure")
                and characteristics is not None and not characteristics & FILE_DEVICE_SECURE_OPEN and name):
            missing.append(name)
        value = call.value("exclusive")
        if value is not None:
            exclusive = bool(value & 0xFF) if exclusive is None else exclusive and bool(value & 0xFF)
        if call.api == "IoCreateDevice" and (name or call.string("name") is not None):
            named_plain = True
    default_security = named_plain and not any_sddl_call and not applies_security and framework == "wdm"
    if world:
        level = EXPOSURE_WORLD
        reasons.append("an SDDL string grants access to non-administrators")
    elif default_security and (links or devices):
        level = EXPOSURE_WORLD
        reasons.append("a named device is created with IoCreateDevice and no explicit security descriptor")
    elif sddls and not unparsable:
        level = EXPOSURE_RESTRICTED
        reasons.append("every resolved SDDL string limits access to privileged principals")
    else:
        level = EXPOSURE_UNKNOWN
    user_paths = tuple(p for p in (user_mode_path(link) for link in links) if p)
    missing_unique = tuple(dict.fromkeys(missing))
    full = (("device names", len(devices)), ("symbolic links", len(links)), ("user-mode paths", len(user_paths)),
            ("SDDL strings", len(sddls)), ("devices without FILE_DEVICE_SECURE_OPEN", len(missing_unique)),
            ("world-accessible SDDL strings", len(world)))
    omitted = [(label, count) for label, count in full if count > MAX_EXPOSURE_ITEMS]
    if len(reasons) > MAX_EXPOSURE_REASONS:
        omitted.append(("exposure reasons", len(reasons)))
    # The lists are capped at what a stored report may hold (TriageReport.from_dict), so a
    # report with many device objects can still be read back; ``omitted`` records each cut.
    return DeviceExposure(
        level=level, devices=tuple(devices[:MAX_EXPOSURE_ITEMS]), links=tuple(links[:MAX_EXPOSURE_ITEMS]),
        user_paths=user_paths[:MAX_EXPOSURE_ITEMS], sddl=tuple(sddls[:MAX_EXPOSURE_ITEMS]),
        interfaces=interfaces, missing_secure_open=missing_unique[:MAX_EXPOSURE_ITEMS],
        exclusive=exclusive, default_security=default_security, world_sddl=tuple(world[:MAX_EXPOSURE_ITEMS]),
        reasons=tuple(reasons[:MAX_EXPOSURE_REASONS]), omitted=tuple(omitted),
    )
