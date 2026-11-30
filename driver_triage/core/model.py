"""Driver-model detection from the evidence an analysis collected."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional, Tuple

__all__ = ["ModelVerdict", "detect_driver_model", "kernel_imports"]

#: Export prefixes that only the kernel (ntoskrnl/HAL/framework libraries) provides,
#: followed by an upper-case letter (``IoCreateDevice``, ``KeBugCheckEx``, ``ExAllocatePool2``).
_KERNEL_PREFIX_RE = re.compile(r"^(?:Iof?|Kf|Ke|Exf?|Mm|Obf?|Ps|Hal|FsRtl|Fs|Se|Po|Cc|Flt|Ndis|Wmi|Ki|Wdf)[A-Z]")
_KERNEL_NAMES = frozenset({"WdfVersionBind", "WdfVersionUnbind", "DbgPrint", "DbgPrintEx", "KeBugCheckEx"})


@dataclass(frozen=True)
class ModelVerdict:
    model: str  # "WDM" | "KMDF" | "unknown"
    kernel: bool
    reasons: Tuple[str, ...] = ()


def kernel_imports(imports: Iterable[str]) -> Tuple[str, ...]:
    """Imported names that exist only in kernel mode (sorted, unique)."""
    found = {name for name in imports if isinstance(name, str)
             and (name in _KERNEL_NAMES or _KERNEL_PREFIX_RE.match(name))}
    return tuple(sorted(found))


def detect_driver_model(*, has_dispatch: bool, has_wdf: bool, imports: Iterable[str],
                        native_subsystem: Optional[bool]) -> ModelVerdict:
    """``KMDF`` with a KMDF binding, ``WDM`` with real kernel-driver evidence (a recovered
    dispatch store, kernel-only imports or the ``NATIVE`` PE subsystem), else ``unknown``."""
    names = list(imports)
    reasons = []
    if has_wdf or "WdfVersionBind" in names:
        return ModelVerdict("KMDF", True, ("KMDF binding (WdfVersionBind / WDF_BIND_INFO)",))
    kernel = kernel_imports(names)
    if has_dispatch:
        reasons.append("DRIVER_OBJECT dispatch stores recovered")
    if kernel:
        reasons.append(f"{len(kernel)} kernel-only import(s) such as {kernel[0]}")
    if native_subsystem:
        reasons.append("PE subsystem NATIVE")
    if reasons:
        return ModelVerdict("WDM", True, tuple(reasons))
    return ModelVerdict("unknown", False, ())
