"""Static rules enforced on the source tree (AST based, no imports executed)."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "driver_triage"
CORE = PACKAGE / "core"
PACKAGE_FILES = sorted(PACKAGE.rglob("*.py"))
CORE_FILES = sorted(CORE.glob("*.py"))
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "requests", "pickle", "marshal", "ctypes",
                     "multiprocessing", "ftplib", "smtplib", "telnetlib", "tomllib", "shelve"}


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _imports(tree: ast.Module):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or ""


def test_file_lists_are_not_empty():
    assert len(CORE_FILES) >= 10 and PACKAGE / "bn_adapter.py" in PACKAGE_FILES


@pytest.mark.parametrize("path", CORE_FILES, ids=lambda p: p.name)
def test_core_is_pure_stdlib(path):
    for level, module in _imports(_tree(path)):
        if level:
            continue  # relative import inside the package
        top = module.split(".")[0]
        assert top != "binaryninja", f"{path.name} imports binaryninja"
        assert top in STDLIB or not STDLIB, f"{path.name} imports non-stdlib module {module}"


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_package_imports_are_relative_and_safe(path):
    tree = _tree(path)
    for level, module in _imports(tree):
        if level == 0:
            assert module.split(".")[0] != "driver_triage", f"absolute self-import in {path.name}"
            assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path.name} calls {node.func.id}()"
        if isinstance(node, ast.Attribute):
            assert node.attr not in ("Self", "override"), f"{path.name} uses typing.{node.attr}"
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {a.name for a in node.names} & {"Self", "override"}


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_python_310_compatible_syntax(path):
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path), feature_version=(3, 10))
    tree = ast.parse(source)
    for node in ast.walk(tree):
        assert type(node).__name__ not in ("TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"), path.name
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"PEP 695 syntax in {path.name}"


@pytest.mark.parametrize("path", [p for p in PACKAGE_FILES if p.name != "__init__.py"],
                         ids=lambda p: str(p.relative_to(ROOT)))
def test_future_annotations_everywhere(path):
    tree = _tree(path)
    futures = [n for n in tree.body if isinstance(n, ast.ImportFrom) and n.module == "__future__"]
    assert any(alias.name == "annotations" for n in futures for alias in n.names), path.name


def test_root_init_is_the_minimal_loader():
    source = (ROOT / "__init__.py").read_text(encoding="utf-8")
    ast.parse(source, feature_version=(3, 10))
    tree = ast.parse(source)
    body = [n for n in tree.body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))]
    # only a missing binaryninja module is silent ...
    probe = body[0]
    assert isinstance(probe, ast.Try) and isinstance(probe.body[0], ast.Import)
    assert probe.body[0].names[0].name == "binaryninja"
    handler = probe.handlers[0]
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    # ... every failure of the plugin itself is caught and logged
    loader = body[1]
    assert isinstance(loader, ast.If)
    inner = loader.body[0]
    assert isinstance(inner, ast.Try) and inner.handlers[0].type.id == "Exception"
    calls = {n.func.id for n in ast.walk(inner.handlers[0]) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert "_log_error" in calls
    imports = [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    assert imports[0].level == 1 and imports[0].module == "driver_triage.plugin"


def test_only_adapter_and_plugin_import_binaryninja():
    importers = sorted(p.name for p in PACKAGE_FILES
                       if any(m.split(".")[0] == "binaryninja" for lvl, m in _imports(_tree(p)) if lvl == 0))
    assert importers == ["bn_adapter.py", "plugin.py"]


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_fstrings_do_not_reuse_their_quote(path):
    """PEP 701 nesting (``f"{x or "-"}"``) only parses on Python 3.12+; the plugin supports 3.10."""
    import io
    import tokenize

    if sys.version_info < (3, 12):
        pytest.skip("older tokenizers reject such f-strings already")
    stack = []
    for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        kind = tokenize.tok_name[token.type]
        if kind == "FSTRING_START":
            quote = token.string.lstrip("rRbBfFuU")[:1]
            assert quote not in stack, f"{path.name}:{token.start[0]} nests an f-string with the same quote"
            stack.append(quote)
        elif kind == "FSTRING_END":
            stack.pop()
        elif kind == "STRING" and stack:
            quote = token.string.lstrip("rRbBfFuU")[:1]
            assert quote not in stack, f"{path.name}:{token.start[0]} reuses the f-string quote {quote}"
