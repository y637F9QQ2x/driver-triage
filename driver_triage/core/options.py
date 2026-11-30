"""Analysis options with validation and clamping (no Binary Ninja dependency)."""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any, Dict, Mapping, Tuple

from .errors import ParseError

__all__ = ["AnalysisOptions", "OPTION_LIMITS"]

#: Inclusive (minimum, maximum) for every integer option.
OPTION_LIMITS: Dict[str, Tuple[int, int]] = {
    "max_call_depth": (0, 6),
    "max_functions": (1, 20_000),
    "max_il_nodes": (1_000, 5_000_000),
}


@dataclass(frozen=True)
class AnalysisOptions:
    """Knobs for one analysis run.  Construction validates strictly."""

    max_call_depth: int = 2
    strict_ioctl_filter: bool = True
    rename_handlers: bool = True
    annotate: bool = True
    highlight: bool = True
    define_wdf_types: bool = True
    show_report: bool = True
    max_functions: int = 400
    max_il_nodes: int = 200_000
    add_tags: bool = True
    apply_prototypes: bool = True
    apply_ioctl_enum: bool = True
    create_missing_functions: bool = True
    wait_for_analysis: bool = True
    remove_stale_annotations: bool = True

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name in OPTION_LIMITS:
                low, high = OPTION_LIMITS[item.name]
                if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                    raise ParseError(f"option {item.name} must be an int in [{low}, {high}], got {value!r}")
            elif not isinstance(value, bool):
                raise ParseError(f"option {item.name} must be a bool, got {value!r}")

    @classmethod
    def from_mapping(cls, values: Mapping[str, Any]) -> "AnalysisOptions":
        """Tolerant constructor: unknown keys are ignored, integers are clamped and
        values of the wrong type fall back to the defaults."""
        defaults = cls()
        kwargs: Dict[str, Any] = {}
        if not isinstance(values, Mapping):
            return defaults
        for item in fields(cls):
            if item.name not in values:
                continue
            value = values[item.name]
            if item.name in OPTION_LIMITS:
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    continue
                if isinstance(value, float):
                    if value != value or value in (float("inf"), float("-inf")):
                        continue
                    value = int(value)
                low, high = OPTION_LIMITS[item.name]
                kwargs[item.name] = max(low, min(high, value))
            elif isinstance(value, bool):
                kwargs[item.name] = value
        return cls(**{**{f.name: getattr(defaults, f.name) for f in fields(cls)}, **kwargs})

    def to_dict(self) -> Dict[str, Any]:
        return {item.name: getattr(self, item.name) for item in fields(self)}

    @property
    def modifies_database(self) -> bool:
        """``True`` when applying a report writes anything into the view."""
        return (self.rename_handlers or self.annotate or self.highlight or self.define_wdf_types or self.add_tags
                or self.apply_prototypes or self.apply_ioctl_enum)

    def report_items(self) -> Tuple[Tuple[str, Any], ...]:
        """The options that change *what is found*, for the report's "Options" line."""
        return tuple(sorted((("strict_ioctl_filter", self.strict_ioctl_filter),
                             ("max_call_depth", self.max_call_depth), ("max_functions", self.max_functions),
                             ("max_il_nodes", self.max_il_nodes),
                             ("create_missing_functions", self.create_missing_functions))))
