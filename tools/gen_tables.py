"""Developer tool: regenerate/verify driver_triage data tables from Windows Kits headers.

Not used at runtime.  Requires a local Windows Driver Kit install (WDK) that
provides ``Include/wdf/kmdf/<ver>/wdffuncenum.h`` and an SDK that provides
``Include/<sdk>/shared/devioctl.h``.

    python tools/gen_tables.py --kits "C:/Program Files (x86)/Windows Kits/10/Include" --write
    python tools/gen_tables.py --kits "..." --check
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ENUM_RE = re.compile(r"^\s*(Wdf\w+?)TableIndex\s*=\s*(\d+)\s*,", re.M)
COUNT_RE = re.compile(r"^\s*WdfFunctionTableNumEntries\s*=\s*(\d+)\s*,", re.M)
DEV_RE = re.compile(r"^#define\s+(FILE_DEVICE_\w+)\s+(0x[0-9A-Fa-f]+)\s*$", re.M)

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "driver_triage" / "core" / "wdf_functions.py"
IOCTL_TARGET = ROOT / "driver_triage" / "core" / "ioctl_names.py"

DEFINE_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(\([^)]*\))?[ \t]*(.*)$", re.M)
IDENT_RE = re.compile(r"[A-Za-z_]\w*")
CAST_RE = re.compile(r"\(\s*(?:ULONG|DWORD|LONG|UINT32|unsigned\s+long|unsigned\s+int|int)\s*\)")
NAME_RE = re.compile(r"^(IOCTL|FSCTL|SMART|OBSOLETE_IOCTL|IOCTL_INTERNAL)_?\w*$")
_MAX_EXPANSIONS = 64


def _logical_lines(text: str) -> str:
    """Join backslash continuations and drop C/C++ comments."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return re.sub(r"\\[ \t]*\r?\n", " ", text)


def collect_macros(paths: list) -> dict:
    """``name -> (params or None, body)`` for every ``#define`` (first definition wins)."""
    macros: dict = {}
    for path in paths:
        text = _logical_lines(path.read_text(encoding="latin-1"))
        for name, params, body in DEFINE_RE.findall(text):
            if name in macros:
                continue
            arg_names = None
            if params:
                arg_names = [p.strip() for p in params[1:-1].split(",") if p.strip()]
            macros[name] = (arg_names, body.strip())
    return macros


def _split_args(text: str, start: int) -> tuple:
    """Arguments of a call whose ``(`` is at ``start``; returns (args, end index after ``)``)."""
    depth = 0
    args, current = [], []
    for index in range(start, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
            if depth == 1:
                continue
        elif char == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(current).strip())
                return args, index + 1
        elif char == "," and depth == 1:
            args.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    raise ValueError("unbalanced parentheses")


def expand(text: str, macros: dict, depth: int = 0) -> str:
    """Expand object- and function-like macros (no token pasting / stringising)."""
    if depth > _MAX_EXPANSIONS:
        raise ValueError("macro expansion too deep")
    out = []
    pos = 0
    while pos < len(text):
        match = IDENT_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos:match.start()])
        name = match.group()
        pos = match.end()
        if name == "CTL_CODE" or name not in macros:
            out.append(name)
            continue
        params, body = macros[name]
        if params is None:
            out.append("(" + expand(body, macros, depth + 1) + ")")
            continue
        rest = text[pos:]
        stripped = rest.lstrip()
        if not stripped.startswith("("):
            out.append(name)
            continue
        args, end = _split_args(text, pos + (len(rest) - len(stripped)))
        if len(args) != len(params):
            raise ValueError(f"wrong argument count for {name}")
        substituted = IDENT_RE.sub(lambda m: "(" + args[params.index(m.group())] + ")"
                                   if m.group() in params else m.group(), body)
        out.append("(" + expand(substituted, macros, depth + 1) + ")")
        pos = end
    return "".join(out)


def known_ioctls(kits: Path) -> dict:
    """``code -> sorted names`` for every SDK/WDK macro that expands through ``CTL_CODE``."""
    sys.path.insert(0, str(ROOT))
    from driver_triage.core.errors import ParseError  # noqa: E402  (dev tool)
    from driver_triage.core.ioctl import parse_ioctl_text  # noqa: E402

    versions = sorted((p for p in kits.iterdir() if (p / "shared").is_dir()), key=lambda p: _version_key(p.name),
                      reverse=True)
    headers = []
    for version in versions:
        for sub in ("shared", "um", "km"):
            folder = version / sub
            if folder.is_dir():
                headers.extend(sorted(folder.rglob("*.h")))
    macros = collect_macros(headers)
    table: dict = {}
    for name, (params, body) in sorted(macros.items()):
        if params is not None or not NAME_RE.match(name) or "CTL_CODE" not in expand(body, macros)[:4096]:
            continue
        try:
            text = CAST_RE.sub("", expand(body, macros))
            code = parse_ioctl_text(text)
        except (ParseError, ValueError):
            continue
        if code >> 16 in (0, 0xFFFF):
            continue
        table.setdefault(code, set()).add(name)
    return {code: tuple(sorted(names)) for code, names in sorted(table.items())}


def render_ioctl_names(kits: Path) -> str:
    table = known_ioctls(kits)
    lines = [
        '"""Well-known Windows SDK/WDK IOCTL and FSCTL codes (generated; do not edit by hand).',
        "",
        "Generated by tools/gen_tables.py: every ``#define`` named IOCTL_*/FSCTL_*/SMART_* in the",
        "Windows Kits shared/, um/ and km/ headers whose expansion goes through ``CTL_CODE``.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from typing import Dict, Tuple",
        "",
        "#: control code -> macro names defining it (sorted).",
        "KNOWN_IOCTL_NAMES: Dict[int, Tuple[str, ...]] = {",
    ]
    for code, names in table.items():
        rendered = ", ".join(f'"{n}"' for n in names)
        lines.append(f"    0x{code:08X}: ({rendered},),")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _version_key(name: str) -> tuple:
    return tuple(int(part) for part in name.split("."))


def parse_funcenum(path: Path) -> tuple:
    text = path.read_text(encoding="latin-1")
    pairs = sorted((int(index), name) for name, index in ENUM_RE.findall(text))
    count_match = COUNT_RE.search(text)
    if count_match is None:
        raise SystemExit(f"WdfFunctionTableNumEntries missing in {path}")
    names = [name for _, name in pairs]
    if [index for index, _ in pairs] != list(range(len(pairs))):
        raise SystemExit(f"non-contiguous enum in {path}")
    if len(names) != int(count_match.group(1)):
        raise SystemExit(f"entry count mismatch in {path}")
    return names, int(count_match.group(1))


def render(kits: Path) -> str:
    kmdf = kits / "wdf" / "kmdf"
    versions = sorted((p.name for p in kmdf.iterdir() if (p / "wdffuncenum.h").exists()), key=_version_key)
    if not versions:
        raise SystemExit(f"no wdffuncenum.h found below {kmdf}")
    tables = {v: parse_funcenum(kmdf / v / "wdffuncenum.h") for v in versions}
    newest = versions[-1]
    names, _ = tables[newest]
    for version, (version_names, count) in tables.items():
        if version_names != names[:count]:
            raise SystemExit(f"KMDF {version} table is not a prefix of {newest}")
    lines = [
        '"""KMDF function-table data (generated; do not edit by hand).',
        "",
        f"Generated by tools/gen_tables.py from Windows Kits wdf/kmdf/{newest}/wdffuncenum.h.",
        "Every installed version was verified to be a prefix of the newest table:",
        "    " + ", ".join(versions),
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from typing import Dict, Tuple",
        "",
        "#: ``WDFFUNCENUM`` order: index ``i`` is ``WdfFunctions[i]`` (``<name>TableIndex``).",
        "KMDF_FUNCTION_NAMES: Tuple[str, ...] = (",
    ]
    lines.extend(f'    "{name}",' for name in names)
    lines.append(")")
    lines.append("")
    lines.append("#: ``WdfFunctionTableNumEntries`` per KMDF (major, minor) found in the WDK headers.")
    lines.append("KMDF_FUNCTION_COUNTS: Dict[Tuple[int, int], int] = {")
    for version in versions:
        major, minor = (int(x) for x in version.split("."))
        lines.append(f"    ({major}, {minor}): {tables[version][1]},")
    lines.append("}")
    return "\n".join(lines) + "\n"


def device_types(kits: Path) -> dict:
    sdks = sorted((p for p in kits.iterdir() if (p / "shared" / "devioctl.h").exists()),
                  key=lambda p: _version_key(p.name))
    if not sdks:
        raise SystemExit("no SDK devioctl.h found")
    text = (sdks[-1] / "shared" / "devioctl.h").read_text(encoding="latin-1")
    return {int(value, 16): name for name, value in DEV_RE.findall(text)}


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kits", required=True, type=Path, help="Windows Kits 10 Include directory")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="rewrite driver_triage/core/wdf_functions.py")
    group.add_argument("--check", action="store_true", help="verify the checked-in tables")
    args = parser.parse_args(argv)
    text = render(args.kits)
    names_text = render_ioctl_names(args.kits)
    if args.write:
        TARGET.write_text(text, encoding="utf-8", newline="\n")
        IOCTL_TARGET.write_text(names_text, encoding="utf-8", newline="\n")
        print(f"wrote {TARGET} and {IOCTL_TARGET}")
        return 0
    ok = TARGET.read_text(encoding="utf-8") == text
    ok_names = IOCTL_TARGET.read_text(encoding="utf-8") == names_text
    sys.path.insert(0, str(ROOT))
    from driver_triage.core.ioctl import DEVICE_TYPE_NAMES  # noqa: E402  (dev tool)

    ok_dev = DEVICE_TYPE_NAMES == device_types(args.kits)
    print(f"wdf_functions.py up to date: {ok}; ioctl_names.py up to date: {ok_names}; "
          f"DEVICE_TYPE_NAMES up to date: {ok_dev}")
    return 0 if ok and ok_dev and ok_names else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
