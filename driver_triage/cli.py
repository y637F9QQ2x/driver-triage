"""Headless batch triage (needs a Binary Ninja licence with headless API access).

    python -m driver_triage driver.sys [more.sys ...]
    python -m driver_triage --format json --output out/ C:/drivers/*.sys
    python -m driver_triage --fail-on high vendor.sys      # exit code 3 when the level is high or worse

With ``--format json`` and several inputs but no ``--output``, standard output is
one JSON array holding a report per analysed file (a single input prints the
report object itself).  Nothing is written into the analysed files.  ``--bndb`` additionally applies the
annotations and saves ``<file>.bndb`` next to each input.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, List, Optional, Sequence, Set, TextIO

from .core.options import OPTION_LIMITS, AnalysisOptions
from .core.report import TriageReport, render_markdown, render_text
from .core.risk import SEVERITY_ORDER, severity_rank

__all__ = ["build_parser", "main", "render", "EXIT_OK", "EXIT_ERROR", "EXIT_NO_BINARYNINJA", "EXIT_THRESHOLD"]

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NO_BINARYNINJA = 2
EXIT_THRESHOLD = 3
_EXTENSIONS = {"md": ".md", "json": ".json", "text": ".txt"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m driver_triage", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="+", help="driver files (or .bndb databases) to analyse")
    parser.add_argument("--format", choices=sorted(_EXTENSIONS), default="text", help="report format (default: text)")
    parser.add_argument("--output", metavar="DIR", help="write <name>.driver-triage.<ext> files into DIR "
                                                        "instead of printing to standard output")
    parser.add_argument("--call-depth", type=int, default=AnalysisOptions().max_call_depth,
                        help="callee levels to follow (%d-%d)" % OPTION_LIMITS["max_call_depth"])
    parser.add_argument("--max-functions", type=int, default=AnalysisOptions().max_functions,
                        help="function budget per phase (%d-%d)" % OPTION_LIMITS["max_functions"])
    parser.add_argument("--max-il-nodes", type=int, default=AnalysisOptions().max_il_nodes,
                        help="IL nodes converted per function; larger functions are truncated (%d-%d)"
                             % OPTION_LIMITS["max_il_nodes"])
    parser.add_argument("--no-strict", action="store_true", help="disable the strict IOCTL filter")
    parser.add_argument("--bndb", action="store_true", help="apply annotations and save <file>.bndb next to the input")
    parser.add_argument("--fail-on", choices=SEVERITY_ORDER, help="exit with code 3 when any report's risk level is "
                                                                  "this severity or worse")
    return parser


def render(report: TriageReport, fmt: str) -> str:
    title = f"Driver Triage: {report.view_name}" if report.view_name else "Driver Triage"
    if fmt == "json":
        return report.to_json(indent=2) + "\n"
    if fmt == "md":
        return render_markdown(report, title)
    return render_text(report, title)


def _options(args: argparse.Namespace) -> AnalysisOptions:
    modify = bool(args.bndb)
    return AnalysisOptions.from_mapping({
        "max_call_depth": args.call_depth, "max_functions": args.max_functions, "max_il_nodes": args.max_il_nodes,
        "strict_ioctl_filter": not args.no_strict, "rename_handlers": modify, "annotate": modify,
        "highlight": modify, "define_wdf_types": modify, "add_tags": modify, "apply_prototypes": modify,
        "apply_ioctl_enum": modify, "show_report": False, "create_missing_functions": True,
    })


def _close(view: Any) -> None:
    """Release a loaded view (``view.file.close()``); never raises."""
    try:
        targets = (getattr(view, "file", None), view)
        for target in targets:
            closer = getattr(target, "close", None)
            if callable(closer):
                closer()
                return
    except Exception:
        pass


def main(argv: Optional[Sequence[str]] = None, *, opener: Optional[Callable[[str], Any]] = None,
         stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        from . import bn_adapter
    except ImportError as exc:
        err.write(f"driver_triage: the binaryninja module is not importable ({exc}); headless use needs Binary "
                  f"Ninja's Python API on sys.path and a licence that allows it.\n")
        return EXIT_NO_BINARYNINJA
    if opener is None:
        loader = getattr(bn_adapter.binaryninja, "load", None)
        if not callable(loader):
            err.write("driver_triage: this binaryninja module has no load(); headless analysis is unavailable.\n")
            return EXIT_NO_BINARYNINJA
        opener = loader
    if args.output:
        try:
            os.makedirs(args.output, exist_ok=True)
        except OSError as exc:
            err.write(f"driver_triage: cannot create the output directory {args.output}: {exc}\n")
            return EXIT_ERROR
    options = _options(args)
    status = EXIT_OK
    worst: List[str] = []
    # several JSON reports on standard output are emitted as one array (concatenated documents are not JSON)
    json_array = args.format == "json" and not args.output and len(args.paths) > 1
    collected: List[Any] = []
    used: Set[str] = set()  # report files written by this run (os.path.normcase)
    for path in args.paths:
        try:
            view = opener(path)
        except Exception as exc:
            err.write(f"driver_triage: cannot open {path}: {exc}\n")
            status = EXIT_ERROR
            continue
        if view is None:
            err.write(f"driver_triage: Binary Ninja could not load {path}\n")
            status = EXIT_ERROR
            continue
        try:
            report, _ = bn_adapter.run_analysis(view, options)
            if args.bndb:
                saver = getattr(view, "create_database", None)
                if not callable(saver) or not saver(path + ".bndb"):
                    err.write(f"driver_triage: could not save {path}.bndb\n")
                    status = EXIT_ERROR
        except Exception as exc:
            err.write(f"driver_triage: analysis of {path} failed: {exc!r}\n")
            status = EXIT_ERROR
            continue
        finally:
            _close(view)
        worst.append(report.risk.level)
        if json_array:
            collected.append(report.to_dict())
            continue
        text = render(report, args.format)
        if args.output:
            name = os.path.basename(path) or "driver"
            ext = _EXTENSIONS[args.format]
            target = os.path.join(args.output, f"{name}.driver-triage{ext}")
            number = 2
            while os.path.normcase(target) in used:  # a/x.sys and b/x.sys must not overwrite each other
                target = os.path.join(args.output, f"{name}.{number}.driver-triage{ext}")
                number += 1
            used.add(os.path.normcase(target))
            try:
                with open(target, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(text)
            except OSError as exc:
                err.write(f"driver_triage: cannot write {target}: {exc}\n")
                status = EXIT_ERROR
                continue
            out.write(f"{path}: {report.risk.level} -> {target}\n")
        else:
            out.write(text)
            if len(args.paths) > 1:
                out.write("\n")
    if json_array:
        out.write(json.dumps(collected, sort_keys=True, indent=2) + "\n")
    if status == EXIT_OK and args.fail_on is not None:
        limit = severity_rank(args.fail_on)
        if any(severity_rank(level) <= limit for level in worst):
            return EXIT_THRESHOLD
    return status
