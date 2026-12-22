"""Keep the fake Binary Ninja API honest: compare it, and the plugin's calls, with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or licence is needed.  The module is skipped when no installation is found
(always on CI); set ``DRIVER_TRIAGE_BN_PYTHON`` to Binary Ninja's ``python``
folder (the one that contains ``binaryninja/``) to check a specific installation.
"""

from __future__ import annotations

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "driver_triage"
SOURCES = (PACKAGE / "bn_adapter.py", PACKAGE / "plugin.py")


def _candidates():
    if os.environ.get("DRIVER_TRIAGE_BN_PYTHON"):
        yield Path(os.environ["DRIVER_TRIAGE_BN_PYTHON"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error"],
    "interaction.py": ["get_save_filename_input", "get_text_line_input", "show_message_box", "show_markdown_report"],
}
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_address"],
    ("settings.py", "Settings"): ["__init__", "register_group", "register_setting", "contains", "get_bool",
                                  "get_integer", "set_bool", "set_integer", "get_bool_with_scope",
                                  "get_integer_with_scope"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("binaryview.py", "BinaryView"): ["read", "get_function_at", "get_functions_containing", "get_functions_by_name",
                                      "get_code_refs", "get_symbol_at", "get_symbols_by_name", "get_symbols_of_type",
                                      "define_user_symbol", "undefine_user_symbol", "define_user_type",
                                      "define_user_data_var", "parse_type_string", "parse_types_from_string",
                                      "store_metadata", "query_metadata", "get_tag_type", "create_tag_type", "add_tag",
                                      "remove_user_data_tags_of_type", "get_type_id", "create_user_function",
                                      "update_analysis_and_wait", "undoable_transaction", "begin_undo_actions",
                                      "commit_undo_actions", "show_markdown_report", "get_comment_at",
                                      "set_comment_at", "get_tags_at", "import_library_type", "get_type_by_name",
                                      "create_database", "remove_user_data_tag", "remove_metadata"],
    ("function.py", "Function"): ["set_comment_at", "get_comment_at", "set_user_instr_highlight", "get_instr_highlight",
                                  "add_tag", "get_function_tags", "get_tags_at", "remove_user_function_tags_of_type",
                                  "remove_user_address_tags_of_type", "set_user_type", "set_int_display_type",
                                  "get_int_display_type", "get_constants_referenced_by", "get_llil_at",
                                  "remove_user_function_tag", "remove_user_address_tag", "__contains__"],
    ("types.py", "Symbol"): ["__init__"],
}
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["arch", "file", "sections", "segments", "functions", "entry_function",
                                      "analysis_progress", "image_base", "start", "address_size"],
    ("function.py", "Function"): ["mlil", "hlil", "parameter_vars", "analysis_skipped", "comment", "name", "symbol",
                                  "has_user_type", "arch", "start"],
    ("binaryview.py", "Section"): ["start", "length", "end", "semantics"],
    ("binaryview.py", "Segment"): ["start", "end"],
    ("filemetadata.py", "FileMetadata"): ["filename"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled"],
}
ENUMS = ["SymbolType", "SymbolBinding", "HighlightStandardColor", "SectionSemantics", "SegmentFlag", "SettingsScope",
         "MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult", "MetadataStoreFlag", "VariableSourceType",
         "IntegerDisplayType", "AnalysisState", "RegisterValueType", "InstructionTextTokenType",
         "MediumLevelILOperation", "HighLevelILOperation"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = list(inspect.signature(func).parameters.values())
    return [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(getattr(fake, cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    params = _fake_params(method)
    if params and params[0] in ("self", "cls"):
        params = params[1:]
    real_params = [p for p in _real_params(real) if p != "handle"]
    assert params[:len(real_params)] == real_params


@pytest.mark.parametrize("module, cls, name",
                         [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_used_by_the_plugin_exist(module, cls, name):
    real = _class(_tree(module), cls)
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    annotated = {n.target.id for n in real.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
    assert name in defined | annotated, f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def _star_exports(module):
    tree = _tree(f"{module}.py")
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in node.targets):
            return set(ast.literal_eval(node.value))
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and not n.name.startswith("_")}


def _exported_names():
    names = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and node.module and \
                (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                names |= _star_exports(node.module)
            else:
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def _plugin_nodes():
    for source in SOURCES:
        yield from ast.walk(ast.parse(source.read_text(encoding="utf-8")))


def _is_named(node, name):
    return (isinstance(node, ast.Name) and node.id == name) or (isinstance(node, ast.Attribute) and node.attr == name)


def test_every_binaryninja_name_the_plugin_uses_is_exported():
    """``binaryninja.X`` and ``getattr(binaryninja, "X")`` (submodules such as ``interaction`` aside)."""
    used = set(name for names in MODULE_FUNCTIONS.values() for name in names)  # reached through _ui(name)
    for node in _plugin_nodes():
        if isinstance(node, ast.Attribute) and _is_named(node.value, "binaryninja"):
            used.add(node.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("getattr", "_attr") and \
                len(node.args) >= 2 and _is_named(node.args[0], "binaryninja") and \
                isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            used.add(node.args[1].value)
    submodules = {path.stem for path in API.glob("*.py")}  # compared case-sensitively (Settings vs settings.py)
    used = {name for name in used if name not in submodules}
    assert used >= {"PluginCommand", "Settings", "BackgroundTaskThread", "Symbol", "SymbolType", "MessageBoxIcon",
                    "HighlightStandardColor", "IntegerDisplayType", "log_info"}
    assert used <= _exported_names(), used - _exported_names()
    assert used <= set(dir(fake))


def test_bv_methods_the_plugin_calls_exist_in_the_real_api():
    """Every ``bv.<member>(...)`` and ``getattr(bv, "...")``/``_attr(bv, "...")`` is a real BinaryView member."""
    real = _class(_tree("binaryview.py"), "BinaryView")
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    called = set()
    for node in _plugin_nodes():
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and _is_named(node.func.value, "bv"):
            called.add(node.func.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("getattr", "_attr") and \
                len(node.args) >= 2 and _is_named(node.args[0], "bv") and isinstance(node.args[1], ast.Constant) and \
                isinstance(node.args[1].value, str):
            called.add(node.args[1].value)
    assert {"read", "get_function_at", "store_metadata", "query_metadata", "undoable_transaction"} <= called
    assert called <= defined, called - defined
