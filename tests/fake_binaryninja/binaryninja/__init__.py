"""Minimal, pure-Python stand-in for the ``binaryninja`` API used by the tests.

Mirrors the names, signatures and enum values of the real Python API (checked
against Binary Ninja's ``binaryninja/*.py``) for exactly the surface used by
driver_triage, plus a few helpers (prefixed ``fake_``/``_reset``) for building
views, functions and IL in tests.
"""

from __future__ import annotations

import contextlib
import enum
import json
import sys
import types
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

__fake__ = True
core_version = "fake-0.0"

# --------------------------------------------------------------------------- enums (real values)


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class VariableSourceType(enum.IntEnum):
    StackVariableSourceType = 0
    RegisterVariableSourceType = 1
    FlagVariableSourceType = 2
    CompositeReturnValueSourceType = 3
    CompositeParameterSourceType = 4


class IntegerDisplayType(enum.IntEnum):
    DefaultIntegerDisplayType = 0
    BinaryDisplayType = 1
    SignedOctalDisplayType = 2
    UnsignedOctalDisplayType = 3
    SignedDecimalDisplayType = 4
    UnsignedDecimalDisplayType = 5
    SignedHexadecimalDisplayType = 6
    UnsignedHexadecimalDisplayType = 7
    CharacterConstantDisplayType = 8
    PointerDisplayType = 9
    FloatDisplayType = 10
    DoubleDisplayType = 11
    EnumerationDisplayType = 12


class AnalysisState(enum.IntEnum):
    InitialState = 0
    HoldState = 1
    IdleState = 2
    DiscoveryState = 3
    DisassembleState = 4
    AnalyzeState = 5
    ExtendedAnalyzeState = 6


class AnalysisProgress:
    def __init__(self, state: AnalysisState, count: int = 0, total: int = 0) -> None:
        self.state = state
        self.count = count
        self.total = total


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3


class RegisterValue:
    def __init__(self, value_type: RegisterValueType, value: int = 0) -> None:
        self.type = value_type
        self.value = value


class ConstantReference:
    def __init__(self, value: int, size: int = 4, pointer: bool = False, intermediate: bool = False) -> None:
        self.value = value
        self.size = size
        self.pointer = pointer
        self.intermediate = intermediate


class InstructionTextTokenType(enum.IntEnum):
    TextToken = 0
    InstructionToken = 1
    OperandSeparatorToken = 2
    RegisterToken = 3
    IntegerToken = 4
    PossibleAddressToken = 5
    BeginMemoryOperandToken = 6
    EndMemoryOperandToken = 7
    FloatingPointToken = 8
    AnnotationToken = 9
    CodeRelativeAddressToken = 10
    ArgumentNameToken = 11


_MLIL_NAMES = """
NOP SET_VAR SET_VAR_FIELD SET_VAR_SPLIT ASSERT FORCE_VER LOAD LOAD_STRUCT STORE STORE_STRUCT VAR VAR_FIELD
VAR_SPLIT ADDRESS_OF ADDRESS_OF_FIELD PASS_BY_REF RETURN_BY_REF CONST CONST_DATA CONST_PTR EXTERN_PTR FLOAT_CONST
IMPORT ADD ADC SUB SBB AND OR XOR LSL LSR ASR ROL RLC ROR RRC MUL MULU_DP MULS_DP DIVU DIVU_DP DIVS DIVS_DP MODU
MODU_DP MODS MODS_DP NEG NOT SX ZX LOW_PART JUMP JUMP_TO RET_HINT CALL CALL_UNTYPED CALL_PARAM SEPARATE_PARAM_LIST
SHARED_PARAM_SLOT VAR_OUTPUT VAR_OUTPUT_FIELD STORE_OUTPUT RET NORET IF GOTO CMP_E CMP_NE CMP_SLT CMP_ULT CMP_SLE
CMP_ULE CMP_SGE CMP_UGE CMP_SGT CMP_UGT TEST_BIT BOOL_TO_INT ADD_OVERFLOW SYSCALL SYSCALL_UNTYPED TAILCALL
TAILCALL_UNTYPED INTRINSIC FREE_VAR_SLOT BP TRAP UNDEF UNIMPL UNIMPL_MEM FADD FSUB FMUL FDIV FSQRT FNEG FABS
FLOAT_TO_INT INT_TO_FLOAT FLOAT_CONV ROUND_TO_INT FLOOR CEIL FTRUNC FCMP_E FCMP_NE FCMP_LT FCMP_LE FCMP_GE FCMP_GT
FCMP_O FCMP_UO SET_VAR_SSA SET_VAR_SSA_FIELD SET_VAR_SPLIT_SSA SET_VAR_ALIASED SET_VAR_ALIASED_FIELD VAR_SSA
VAR_SSA_FIELD VAR_ALIASED VAR_ALIASED_FIELD VAR_SPLIT_SSA ASSERT_SSA FORCE_VER_SSA CALL_SSA CALL_UNTYPED_SSA
SYSCALL_SSA SYSCALL_UNTYPED_SSA TAILCALL_SSA TAILCALL_UNTYPED_SSA CALL_PARAM_SSA CALL_OUTPUT_SSA VAR_OUTPUT_SSA
VAR_OUTPUT_SSA_FIELD VAR_OUTPUT_ALIASED VAR_OUTPUT_ALIASED_FIELD MEMORY_INTRINSIC_OUTPUT_SSA LOAD_SSA LOAD_STRUCT_SSA
STORE_SSA STORE_STRUCT_SSA INTRINSIC_SSA MEMORY_INTRINSIC_SSA FREE_VAR_SLOT_SSA VAR_PHI MEM_PHI BLOCK_TO_EXPAND
BSWAP POPCNT CLZ CTZ RBIT CLS MINS MAXS MINU MAXU ABS
""".split()

_HLIL_NAMES = """
NOP BLOCK IF WHILE DO_WHILE FOR SWITCH CASE BREAK CONTINUE JUMP RET NORET GOTO LABEL VAR_DECLARE VAR_INIT ASSIGN
ASSIGN_UNPACK FORCE_VER ASSERT VAR STRUCT_FIELD ARRAY_INDEX SPLIT DEREF DEREF_FIELD ADDRESS_OF PASS_BY_REF
RETURN_BY_REF CONST CONST_DATA CONST_PTR EXTERN_PTR FLOAT_CONST IMPORT ADD ADC SUB SBB AND OR XOR LSL LSR ASR ROL
RLC ROR RRC MUL MULU_DP MULS_DP DIVU DIVU_DP DIVS DIVS_DP MODU MODU_DP MODS MODS_DP NEG NOT SX ZX LOW_PART CALL
CMP_E CMP_NE CMP_SLT CMP_ULT CMP_SLE CMP_ULE CMP_SGE CMP_UGE CMP_SGT CMP_UGT TEST_BIT BOOL_TO_INT ADD_OVERFLOW
SYSCALL TAILCALL INTRINSIC BP TRAP UNDEF UNIMPL UNIMPL_MEM STRUCT_INIT STRUCT_INIT_FIELD FADD FSUB FMUL FDIV FSQRT
FNEG FABS FLOAT_TO_INT INT_TO_FLOAT FLOAT_CONV ROUND_TO_INT FLOOR CEIL FTRUNC FCMP_E FCMP_NE FCMP_LT FCMP_LE FCMP_GE
FCMP_GT FCMP_O FCMP_UO UNREACHABLE WHILE_SSA DO_WHILE_SSA FOR_SSA VAR_INIT_SSA ASSIGN_MEM_SSA ASSIGN_UNPACK_MEM_SSA
FORCE_VER_SSA ASSERT_SSA VAR_SSA VAR_SSA_PARTIAL ARRAY_INDEX_SSA DEREF_SSA DEREF_FIELD_SSA CALL_SSA SYSCALL_SSA
INTRINSIC_SSA VAR_PHI MEM_PHI BSWAP POPCNT CLZ CTZ RBIT CLS MINS MAXS MINU MAXU ABS
""".split()

MediumLevelILOperation = enum.IntEnum(  # type: ignore[misc]
    "MediumLevelILOperation", [("MLIL_" + name, index) for index, name in enumerate(_MLIL_NAMES)]
)
HighLevelILOperation = enum.IntEnum(  # type: ignore[misc]
    "HighLevelILOperation", [("HLIL_" + name, index) for index, name in enumerate(_HLIL_NAMES)]
)

# --------------------------------------------------------------------------- logging

LOG_RECORDS: List[Tuple[str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG_RECORDS.append((level, str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


def log_alert(text: Any, logger: str = "") -> None:
    _log("alert", text, logger)


# --------------------------------------------------------------------------- interaction


class _InteractionState:
    def __init__(self) -> None:
        self.text_inputs: List[Any] = []
        self.int_inputs: List[Any] = []
        self.messages: List[Tuple[str, str]] = []
        self.message_buttons: List[Any] = []
        self.message_answers: List[Any] = []
        self.save_names: List[Any] = []
        self.save_prompts: List[Tuple[str, str, str]] = []
        self.reports: List[Tuple[str, str, str]] = []


INTERACTION = _InteractionState()


def get_text_line_input(prompt: str, title: str) -> Any:
    return INTERACTION.text_inputs.pop(0) if INTERACTION.text_inputs else None


def get_int_input(prompt: str, title: str) -> Any:
    return INTERACTION.int_inputs.pop(0) if INTERACTION.int_inputs else None


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    INTERACTION.messages.append((title, text))
    INTERACTION.message_buttons.append((buttons, icon))
    if INTERACTION.message_answers:
        return INTERACTION.message_answers.pop(0)
    return MessageBoxButtonResult.OKButton


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Any:
    INTERACTION.save_prompts.append((prompt, ext, default_name))
    return INTERACTION.save_names.pop(0) if INTERACTION.save_names else None


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    INTERACTION.reports.append((title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    INTERACTION.reports.append((title, contents, contents))


interaction = types.ModuleType("binaryninja.interaction")
for _name in ("get_text_line_input", "get_int_input", "show_message_box", "show_markdown_report",
              "show_plain_text_report", "get_save_filename_input"):
    setattr(interaction, _name, globals()[_name])
sys.modules["binaryninja.interaction"] = interaction

# --------------------------------------------------------------------------- PluginCommand


class _CommandRecord:
    def __init__(self, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        self.kind = kind
        self.name = name
        self.description = description
        self.action = action
        self.is_valid = is_valid

    def __repr__(self) -> str:
        return f"<PluginCommand {self.kind}: {self.name}>"


class PluginCommand:
    """Records registrations instead of talking to a native core."""

    registered: List[_CommandRecord] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("invalid plugin command registration")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append(_CommandRecord(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("default", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def fake_get(cls, name: str) -> Optional[_CommandRecord]:
        for record in cls.registered:
            if record.name == name:
                return record
        return None

    @classmethod
    def _reset(cls) -> None:
        cls.registered.clear()


# --------------------------------------------------------------------------- Settings


class Settings:
    """Dict-backed settings with the real method names (schema is shared like 'default')."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[Tuple[Any, str], Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not group or not isinstance(title, str):
            raise TypeError("invalid settings group")
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        props = json.loads(properties)
        for required in ("title", "type", "description"):
            if required not in props:
                return False
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            return False
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    def _get(self, key: str, resource: Any, kind: Tuple[type, ...]) -> Any:
        if key not in self._schema:
            raise KeyError(key)
        if resource is not None and (id(resource), key) in self._values:
            return self._values[(id(resource), key)]
        if (None, key) in self._values:
            return self._values[(None, key)]
        return self._schema[key].get("default")

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, (bool,)))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, (int,)))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, resource, (float,)))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, (str,)))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return list(self._get(key, resource, (list,)) or [])

    def get_json(self, key: str, resource: Any = None) -> str:
        return json.dumps(self._get(key, resource, (object,)))

    def _get_with_scope(self, key: str, resource: Any, scope: Any) -> Tuple[Any, "SettingsScope"]:
        """Like the real API: the value of the most specific level at or below ``scope``
        (``SettingsAutoScope``: all levels) and the level it came from."""
        if key not in self._schema:
            raise KeyError(key)
        auto = scope in (SettingsScope.SettingsAutoScope, None)
        resource_level = auto or scope == SettingsScope.SettingsResourceScope
        user_level = resource_level or scope in (SettingsScope.SettingsUserScope, SettingsScope.SettingsProjectScope)
        if resource_level and resource is not None and (id(resource), key) in self._values:
            return self._values[(id(resource), key)], SettingsScope.SettingsResourceScope
        if user_level and (None, key) in self._values:
            return self._values[(None, key)], SettingsScope.SettingsUserScope
        return self._schema[key].get("default"), SettingsScope.SettingsDefaultScope

    def get_bool_with_scope(self, key: str, resource: Any = None,
                            scope: Any = SettingsScope.SettingsAutoScope) -> Tuple[bool, "SettingsScope"]:
        value, found = self._get_with_scope(key, resource, scope)
        return bool(value), found

    def get_integer_with_scope(self, key: str, resource: Any = None,
                               scope: Any = SettingsScope.SettingsAutoScope) -> Tuple[int, "SettingsScope"]:
        value, found = self._get_with_scope(key, resource, scope)
        return int(value), found

    def _set(self, key: str, value: Any, resource: Any) -> bool:
        if key not in self._schema:
            return False
        self._values[(None if resource is None else id(resource), key)] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource)

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource)

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value), resource)

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource)

    def set_json(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, json.loads(value), resource)

    def reset(self, key: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        self._values.pop((None if resource is None else id(resource), key), None)
        return True

    @classmethod
    def _reset(cls) -> None:
        cls._groups.clear()
        cls._schema.clear()
        cls._values.clear()


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self._cancelled = False
        self.finished = False

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        if value:
            self.cancel()

    def cancel(self) -> None:
        self._cancelled = True

    def finish(self) -> None:
        self.finished = True


class BackgroundTaskThread(BackgroundTask):
    """``start`` runs ``run`` synchronously (like the real thread wrapper, finish() always follows)."""

    started: List["BackgroundTaskThread"] = []

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- symbols / types


class Symbol:
    def __init__(self, sym_type: Any, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None, ordinal: int = 0) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        self.type = SymbolType(sym_type)
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name if full_name is not None else short_name
        self.raw_name = raw_name if raw_name is not None else self.full_name
        self.binding = binding if binding is not None else SymbolBinding.NoBinding
        self.namespace = namespace
        self.ordinal = ordinal
        self.auto = False

    @property
    def name(self) -> str:
        return self.raw_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: \"{self.full_name}\" @ {self.address:#x}>"


CoreSymbol = Symbol


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data

    def __repr__(self) -> str:
        return f"<tag {self.type.name}: {self.data}>"


class Type:
    """Opaque parsed type (records its source text)."""

    def __init__(self, text: str, name: str = "") -> None:
        self.text = text
        self.name = name

    def immutable_copy(self) -> "Type":
        return self

    def __repr__(self) -> str:
        return f"<type: {self.name or self.text[:30]}>"


class QualifiedName(str):
    pass


class BasicTypeParserResult:
    def __init__(self, types: Dict[Any, Any], variables: Dict[Any, Any], functions: Dict[Any, Any]) -> None:
        self.types = types
        self.variables = variables
        self.functions = functions


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename


# --------------------------------------------------------------------------- IL


class Variable:
    def __init__(self, name: str, source_type: VariableSourceType = VariableSourceType.RegisterVariableSourceType,
                 index: int = 0, storage: int = 0) -> None:
        self.name = name
        self.source_type = VariableSourceType(source_type)
        self.index = index
        self.storage = storage

    @property
    def identifier(self) -> int:
        return hash((int(self.source_type), self.index, self.storage)) & 0xFFFFFFFFFFFF

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Variable) and (self.source_type, self.index, self.storage) == (
            other.source_type, other.index, other.storage)

    def __hash__(self) -> int:
        return hash((int(self.source_type), self.index, self.storage))

    def __repr__(self) -> str:
        return f"<var {self.name}>"


class SSAVariable:
    def __init__(self, var: Variable, version: int) -> None:
        self.var = var
        self.version = version


class _ILInstruction:
    _enum: Any = None
    _prefix = ""

    def __init__(self, operation: Any, operands: Sequence[Tuple[str, Any]] = (), address: int = 0,
                 size: int = 0, detailed: bool = True) -> None:
        self.operation = operation
        self._operands = list(operands)
        self.address = address
        self.size = size
        self._detailed = detailed

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        if not self._detailed:
            raise AttributeError("detailed_operands")
        return [(name, value, type(value).__name__) for name, value in self._operands]

    @property
    def operands(self) -> List[Any]:
        return [value for _, value in self._operands]

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        for key, value in self.__dict__.get("_operands", []):
            if key == name:
                return value
        raise AttributeError(name)

    def __repr__(self) -> str:
        return f"<{self.operation.name} @ {self.address:#x}>"


class MediumLevelILInstruction(_ILInstruction):
    pass


class HighLevelILInstruction(_ILInstruction):
    pass


def fake_mlil(op: str, address: int = 0, size: int = 0, detailed: bool = True, **operands: Any) -> MediumLevelILInstruction:
    """Build an MLIL node: ``fake_mlil("STORE_STRUCT", dest=..., offset=0xe0, src=...)``."""
    return MediumLevelILInstruction(MediumLevelILOperation["MLIL_" + op], list(operands.items()), address, size, detailed)


def fake_hlil(op: str, address: int = 0, size: int = 0, detailed: bool = True, **operands: Any) -> HighLevelILInstruction:
    return HighLevelILInstruction(HighLevelILOperation["HLIL_" + op], list(operands.items()), address, size, detailed)


class MediumLevelILFunction:
    def __init__(self, instructions: Sequence[Any]) -> None:
        self._instructions = list(instructions)
        for index, instr in enumerate(self._instructions):
            if isinstance(instr, _ILInstruction):
                instr.__dict__["function"] = self
                instr.__dict__["instr_index"] = index

    def __getitem__(self, index: int) -> Any:
        if not isinstance(index, int) or not 0 <= index < len(self._instructions):
            raise IndexError(index)
        return self._instructions[index]

    @property
    def instructions(self) -> Iterator[Any]:
        return iter(self._instructions)

    @property
    def ssa_form(self) -> "MediumLevelILFunction":
        return self

    def __len__(self) -> int:
        return len(self._instructions)


class HighLevelILFunction:
    def __init__(self, root: Any) -> None:
        self.root = root

    @property
    def instructions(self) -> Iterator[Any]:
        return iter([self.root] if self.root is not None else [])


class InstructionTextToken:
    def __init__(self, token_type: Any, text: str, value: int = 0) -> None:
        self.type = InstructionTextTokenType(token_type)
        self.text = text
        self.value = value


class Architecture:
    def __init__(self, name: str = "x86_64", address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size
        self.default_int_size = 4
        self.instruction_text: Dict[int, Tuple[List[InstructionTextToken], int]] = {}

    def get_instruction_text(self, data: bytes, addr: int) -> Optional[Tuple[List[InstructionTextToken], int]]:
        return self.instruction_text.get(addr)

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class Platform:
    def __init__(self, name: str) -> None:
        self.name = name


# --------------------------------------------------------------------------- functions / views


class Function:
    def __init__(self, view: "BinaryView", start: int, name: Optional[str] = None, *, size: int = 0x100,
                 mlil: Optional[Sequence[Any]] = None, hlil: Any = None, params: Sequence[Variable] = (),
                 arch: Optional[Architecture] = None, auto_named: bool = True, mlil_error: bool = False) -> None:
        self._view = view
        self.start = start
        self.size = size
        self._arch = arch
        self._params = list(params)
        self._mlil = None if mlil is None else MediumLevelILFunction(mlil)
        self._hlil = None if hlil is None else HighLevelILFunction(hlil)
        self._mlil_error = mlil_error
        self.comments: Dict[int, str] = {}
        self.user_highlights: Dict[int, Any] = {}
        self.auto_highlights: Dict[int, Any] = {}
        self.comment = ""
        symbol = Symbol(SymbolType.FunctionSymbol, start, name or f"sub_{start:x}")
        symbol.auto = auto_named
        self.symbol = symbol
        self.address_tags: Dict[int, List[Tag]] = {}
        self.function_tag_list: List[Tag] = []
        self.user_type: Any = None
        self.int_displays: Dict[Tuple[int, int, int], Tuple[Any, Any]] = {}
        self.analysis_skipped = False
        self.constants: Dict[int, List[ConstantReference]] = {}
        self.llil: Dict[int, Any] = {}

    @property
    def name(self) -> str:
        return self.symbol.name

    @name.setter
    def name(self, value: str) -> None:
        old = self.symbol
        symbol = Symbol(SymbolType.FunctionSymbol, self.start, value)
        symbol.auto = False
        self.symbol = symbol
        self._view._replace_symbol(old, symbol)

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def arch(self) -> Architecture:
        return self._arch or self._view.arch

    @property
    def platform(self) -> Optional[Platform]:
        return self._view.platform

    @property
    def mlil(self) -> Optional[MediumLevelILFunction]:
        if self._mlil_error:
            raise RuntimeError("MLIL unavailable")
        return self._mlil

    @property
    def mlil_if_available(self) -> Optional[MediumLevelILFunction]:
        return self._mlil

    @property
    def hlil(self) -> Optional[HighLevelILFunction]:
        return self._hlil

    @property
    def hlil_if_available(self) -> Optional[HighLevelILFunction]:
        return self._hlil

    @property
    def parameter_vars(self) -> List[Variable]:
        return list(self._params)

    @property
    def lowest_address(self) -> int:
        return self.start

    @property
    def highest_address(self) -> int:
        return self.start + max(1, self.size) - 1

    def __contains__(self, value: Any) -> bool:
        # the real Function.__contains__ tests whether one of its basic blocks holds the address
        return isinstance(value, int) and self.start <= value < self.start + max(1, self.size)

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_user_instr_highlight(self, addr: int, color: Any, arch: Any = None) -> None:
        self.user_highlights[addr] = color

    def set_auto_instr_highlight(self, addr: int, color: Any, arch: Any = None) -> None:
        self.auto_highlights[addr] = color

    def get_instr_highlight(self, addr: int, arch: Any = None) -> "HighlightColor":
        return HighlightColor(self.user_highlights.get(addr, HighlightStandardColor.NoHighlightColor))

    # tags (real signatures: binaryninja/function.py)
    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Any = None) -> None:
        found = self._view.get_tag_type(tag_type)
        if found is None:
            return
        tag = Tag(found, data)
        if addr is None:
            self.function_tag_list.append(tag)
        else:
            self.address_tags.setdefault(addr, []).append(tag)

    def get_tags_at(self, addr: int, arch: Any = None, auto: Optional[bool] = None) -> List[Tag]:
        return list(self.address_tags.get(addr, []))

    def get_function_tags(self, auto: Optional[bool] = None, tag_type: Optional[str] = None) -> List[Tag]:
        return [t for t in self.function_tag_list if tag_type is None or t.type.name == tag_type]

    def remove_user_address_tags_of_type(self, addr: int, tag_type: str, arch: Any = None) -> None:
        self.address_tags[addr] = [t for t in self.address_tags.get(addr, []) if t.type.name != tag_type]

    def remove_user_function_tags_of_type(self, tag_type: str) -> None:
        self.function_tag_list = [t for t in self.function_tag_list if t.type.name != tag_type]

    def remove_user_address_tag(self, addr: int, tag: Tag, arch: Any = None) -> None:
        self.address_tags[addr] = [t for t in self.address_tags.get(addr, []) if t is not tag]

    def remove_user_function_tag(self, tag: Tag) -> None:
        self.function_tag_list = [t for t in self.function_tag_list if t is not tag]

    # types and display
    @property
    def has_user_type(self) -> bool:
        return self.user_type is not None

    def set_user_type(self, value: Any) -> None:
        if isinstance(value, str):
            value, _ = self._view.parse_type_string(value)
        self.user_type = value

    def set_int_display_type(self, instr_addr: int, value: int, operand: int, display_type: Any, arch: Any = None,
                             enum_display_typeid: Any = None) -> None:
        if isinstance(display_type, str):
            display_type = IntegerDisplayType[display_type]
        self.int_displays[(instr_addr, value, operand)] = (IntegerDisplayType(display_type), enum_display_typeid)

    def get_int_display_type(self, instr_addr: int, value: int, operand: int, arch: Any = None) -> Any:
        return self.int_displays.get((instr_addr, value, operand), (IntegerDisplayType.DefaultIntegerDisplayType,))[0]

    def get_constants_referenced_by(self, addr: int, arch: Any = None) -> List[ConstantReference]:
        return list(self.constants.get(addr, []))

    def get_llil_at(self, addr: int, arch: Any = None) -> Any:
        return self.llil.get(addr)

    def __repr__(self) -> str:
        return f"<func: {self.start:#x}>"


class HighlightColor:
    def __init__(self, color: Any = None, alpha: int = 255) -> None:
        self.color = color
        self.alpha = alpha


class Segment:
    def __init__(self, start: int, length: int, flags: int = SegmentFlag.SegmentReadable) -> None:
        self.start = start
        self.length = length
        self.flags = flags

    @property
    def end(self) -> int:
        return self.start + self.length

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.semantics = semantics
        self.type = ""

    @property
    def end(self) -> int:
        return self.start + self.length


class ReferenceSource:
    def __init__(self, function: Optional[Function], arch: Optional[Architecture], address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address


class DataVariable:
    def __init__(self, address: int, var_type: Any, name: Optional[str]) -> None:
        self.address = address
        self.type = var_type
        self.name = name


class BinaryView:
    """bytearray-backed view mapped at ``start``."""

    def __init__(self, data: bytes = b"", start: int = 0x140000000, *, arch: Optional[Architecture] = None,
                 view_type: str = "PE", filename: str = "test.sys", platform: str = "windows-x86_64") -> None:
        self._data = bytearray(data)
        self._start = start
        self.arch = arch or Architecture()
        self.platform = Platform(platform)
        self.view_type = view_type
        self.file = FileMetadata(filename)
        self.segments: List[Segment] = []
        self.sections: Dict[str, Section] = {}
        self.functions: List[Function] = []
        self.entry_function: Optional[Function] = None
        self._symbols: List[Symbol] = []
        self._metadata: Dict[str, Any] = {}
        self._comments: Dict[int, str] = {}
        self._code_refs: Dict[int, List[ReferenceSource]] = {}
        self.user_types: Dict[str, Any] = {}
        self.data_vars: Dict[int, DataVariable] = {}
        self.reports: List[Tuple[str, str, str]] = []
        self.undo_log: List[str] = []
        self.parse_type_error: Optional[Exception] = None
        self.tag_types: Dict[str, TagType] = {}
        self.data_tags: Dict[int, List[Tag]] = {}
        self.library_types: Dict[str, Any] = {}
        self.analysis_state = AnalysisState.IdleState
        self.analysis_waits = 0
        self.created_functions: List[int] = []
        self.databases: List[str] = []
        if data:
            self.segments.append(Segment(start, len(data)))

    # ---------------------------------------------------------------- memory
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    @property
    def image_base(self) -> int:
        return self._start

    @property
    def entry_point(self) -> int:
        return self.entry_function.start if self.entry_function else self._start

    @property
    def address_size(self) -> int:
        return self.arch.address_size

    def read(self, addr: int, length: int) -> bytes:
        if length <= 0 or addr < self._start:
            return b""
        offset = addr - self._start
        return bytes(self._data[offset:offset + length])

    def write(self, addr: int, data: bytes) -> int:
        offset = addr - self._start
        if offset < 0:
            return 0
        if offset + len(data) > len(self._data):
            self._data.extend(b"\0" * (offset + len(data) - len(self._data)))
        self._data[offset:offset + len(data)] = data
        return len(data)

    def read_int(self, address: int, size: int, sign: bool = True, endian: Any = None) -> int:
        raw = self.read(address, size)
        if len(raw) != size:
            raise ValueError(f"Couldn't read {size} bytes from address: {address:#x}")
        return int.from_bytes(raw, "little", signed=sign)

    def read_pointer(self, address: int, size: Optional[int] = None) -> int:
        return self.read_int(address, size or self.address_size, False)

    def is_valid_offset(self, addr: int) -> bool:
        return self._start <= addr < self.end

    def fake_add_section(self, name: str, start: int, length: int,
                         semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> Section:
        section = Section(name, start, length, semantics)
        self.sections[name] = section
        return section

    # ------------------------------------------------------------- functions
    def fake_add_function(self, start: int, name: Optional[str] = None, **kwargs: Any) -> Function:
        func = Function(self, start, name, **kwargs)
        self.functions.append(func)
        self._symbols.append(func.symbol)
        return func

    def create_user_function(self, addr: int, plat: Any = None) -> Optional[Function]:
        existing = self.get_function_at(addr)
        if existing is not None:
            return existing
        self.created_functions.append(addr)
        return self.fake_add_function(addr, mlil=[], auto_named=True)

    def update_analysis_and_wait(self) -> None:
        self.analysis_waits += 1

    @property
    def analysis_progress(self) -> AnalysisProgress:
        return AnalysisProgress(self.analysis_state)

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        for func in self.functions:
            if func.start == addr:
                return func
        return None

    def get_functions_at(self, addr: int) -> List[Function]:
        return [f for f in self.functions if f.start == addr]

    def get_functions_containing(self, addr: int, plat: Any = None) -> List[Function]:
        return [f for f in self.functions if addr in f]

    def get_functions_by_name(self, name: str, plat: Any = None, ordered_filter: Any = None) -> List[Function]:
        return [f for f in self.functions if f.name == name]

    # --------------------------------------------------------------- symbols
    def _replace_symbol(self, old: Symbol, new: Symbol) -> None:
        self._symbols = [s for s in self._symbols if s is not old]
        self._symbols.append(new)

    def fake_add_symbol(self, sym_type: SymbolType, address: int, name: str, auto: bool = True) -> Symbol:
        symbol = Symbol(sym_type, address, name)
        symbol.auto = auto
        self._symbols.append(symbol)
        return symbol

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        matches = [s for s in self._symbols if s.address == addr]
        for symbol in matches:
            if not symbol.auto:
                return symbol
        return matches[0] if matches else None

    def get_symbols_by_name(self, name: str, namespace: Any = None, ordered_filter: Any = None) -> List[Symbol]:
        return [s for s in self._symbols if name in (s.name, s.short_name, s.full_name)]

    def get_symbol_by_raw_name(self, name: str, namespace: Any = None) -> Optional[Symbol]:
        for symbol in self._symbols:
            if symbol.raw_name == name:
                return symbol
        return None

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None, namespace: Any = None) -> List[Symbol]:
        if start is None:
            return list(self._symbols)
        return [s for s in self._symbols if start <= s.address < start + (length or 1)]

    def get_symbols_of_type(self, sym_type: Any, start: Optional[int] = None, length: Optional[int] = None,
                            namespace: Any = None) -> List[Symbol]:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        return [s for s in self.get_symbols(start, length) if s.type == sym_type]

    def define_user_symbol(self, sym: Symbol) -> None:
        sym.auto = False
        self._symbols = [s for s in self._symbols if not (s.address == sym.address and not s.auto
                                                          and s.type == sym.type)]
        self._symbols.append(sym)

    def undefine_user_symbol(self, sym: Symbol) -> None:
        self._symbols = [s for s in self._symbols if s is not sym]
        for func in self.functions:
            if func.symbol is sym:
                restored = Symbol(SymbolType.FunctionSymbol, func.start, f"sub_{func.start:x}")
                restored.auto = True
                func.symbol = restored
                self._symbols.append(restored)

    def define_auto_symbol(self, sym: Symbol) -> None:
        sym.auto = True
        self._symbols.append(sym)

    @property
    def symbols(self) -> Dict[str, List[Symbol]]:
        result: Dict[str, List[Symbol]] = {}
        for symbol in self._symbols:
            result.setdefault(symbol.name, []).append(symbol)
        return result

    # ------------------------------------------------------------ references
    def fake_add_code_ref(self, target: int, function: Function, address: int) -> None:
        self._code_refs.setdefault(target, []).append(ReferenceSource(function, self.arch, address))

    def get_code_refs(self, addr: int, length: Optional[int] = None, max_items: Optional[int] = None
                      ) -> Iterator[ReferenceSource]:
        refs = list(self._code_refs.get(addr, []))
        if max_items is not None:
            refs = refs[:max_items]
        return iter(refs)

    # ------------------------------------------------------------- metadata
    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        if not isinstance(md, (str, int, float, bool, bytes, list, dict)):
            raise TypeError("unsupported metadata type")
        self._metadata[key] = md

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)
        return self._metadata[key]

    def get_metadata(self, key: str, default: Any = None) -> Any:
        return self._metadata.get(key, default)

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)

    # -------------------------------------------------------------- comments
    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self._comments[addr] = comment
        else:
            self._comments.pop(addr, None)

    def get_comment_at(self, addr: int) -> str:
        return self._comments.get(addr, "")

    # ------------------------------------------------------------------ undo
    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        self.undo_log.append("begin")
        try:
            yield
        except BaseException:
            self.undo_log.append("revert")
            raise
        self.undo_log.append("commit")

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self.undo_log.append("begin_undo_actions")
        return "undo-1"

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_log.append(f"commit_undo_actions:{id}")

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_log.append(f"revert_undo_actions:{id}")

    # ------------------------------------------------------------------ tags
    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self.tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self.tag_types.get(name)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is not None:
            self.data_tags.setdefault(addr, []).append(Tag(tag_type, data))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        return list(self.data_tags.get(addr, []))

    def remove_user_data_tags_of_type(self, addr: int, tag_type: str) -> None:
        self.data_tags[addr] = [t for t in self.data_tags.get(addr, []) if t.type.name != tag_type]

    def remove_user_data_tag(self, addr: int, tag: Tag) -> None:
        self.data_tags[addr] = [t for t in self.data_tags.get(addr, []) if t is not tag]

    def create_database(self, filename: str, progress_func: Any = None, settings: Any = None) -> bool:
        self.databases.append(filename)
        return True

    # ----------------------------------------------------------------- types
    def get_type_by_name(self, name: Any) -> Optional[Any]:
        return self.user_types.get(str(name))

    def import_library_type(self, name: str, lib: Any = None) -> Optional[Any]:
        found = self.library_types.get(name)
        if found is not None:
            self.user_types.setdefault(name, found)
        return found

    def get_type_id(self, name: Any) -> str:
        return f"id:{name}" if str(name) in self.user_types else ""

    def parse_type_string(self, text: str, import_dependencies: bool = True) -> Tuple[Type, QualifiedName]:
        if self.parse_type_error is not None:
            raise self.parse_type_error
        if not isinstance(text, str) or not text.strip():
            raise SyntaxError("empty type")
        name = text.strip().split("{", 1)[0].replace("struct", "").replace("*", "").strip()
        return Type(text, name), QualifiedName(name)

    def parse_types_from_string(self, text: str, options: Any = None, include_dirs: Any = None,
                                import_dependencies: bool = True) -> "BasicTypeParserResult":
        if self.parse_type_error is not None:
            raise self.parse_type_error
        if not isinstance(text, str):
            raise ValueError("Source must be a string")
        types: Dict[QualifiedName, Type] = {}
        for chunk in text.split("struct ")[1:]:
            name = chunk.split("{", 1)[0].strip()
            if name:
                types[QualifiedName(name)] = Type(text, name)
        return BasicTypeParserResult(types, {}, {})

    def define_user_type(self, name: Any, type_obj: Any) -> None:
        self.user_types[str(name)] = type_obj

    def define_user_data_var(self, addr: int, var_type: Any, name: Any = None) -> DataVariable:
        if isinstance(var_type, str):
            var_type, _ = self.parse_type_string(var_type)
        var = DataVariable(addr, var_type, name if isinstance(name, str) else None)
        self.data_vars[addr] = var
        if isinstance(name, str):
            self.define_user_symbol(Symbol(SymbolType.DataSymbol, addr, name))
        return var

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    # --------------------------------------------------------------- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        self.reports.append((title, contents, contents))

    def __repr__(self) -> str:
        return f"<BinaryView: {self.file.filename}, start {self._start:#x}>"


FakeBinaryView = BinaryView


_LOADABLE: Dict[str, Any] = {}


def load(*args: Any, **kwargs: Any) -> Any:
    """``binaryninja.load(path)``: views registered with ``fake_register_load``."""
    path = args[0] if args else kwargs.get("source")
    view = _LOADABLE.get(str(path))
    if isinstance(view, Exception):
        raise view
    return view


def fake_register_load(path: str, view: Any) -> None:
    _LOADABLE[str(path)] = view


def _reset() -> None:
    """Reset all global fake state (commands, settings, logs, interaction queues)."""
    PluginCommand._reset()
    Settings._reset()
    LOG_RECORDS.clear()
    BackgroundTaskThread.started.clear()
    INTERACTION.__init__()
    _LOADABLE.clear()
