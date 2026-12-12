"""Heuristic attack-surface assessment for driver IOCTL interfaces.

Findings are *review pointers*, not vulnerability verdicts: they mark places
where Windows drivers commonly go wrong (``METHOD_NEITHER`` buffers that are
never probed, buffered requests used without length checks, IOCTLs any handle
holder may send to a world-accessible device, kernel capabilities reachable from
an IOCTL handler, privileged instructions anywhere in the image).

**Several routines for one major.**  KMDF callbacks of one queue/device
(``EvtIoDeviceControl``, ``EvtIoInCallerContext``, ``EvtIoDefault`` ...) and a WDM
routine plus an IRP preprocess callback serve the same requests.  Each routine is
assessed separately, so a finding names (and points at) the routine whose code
shows the problem, while mitigating evidence (probes, length comparisons, MDL
NULL checks) is pooled across the routines of the same major and framework,
because a probe made in ``EvtIoInCallerContext`` protects the buffer the
``EvtIoDeviceControl`` callback later uses.

**Level and score.**  The level is the severity of the worst finding (``none``
without findings).  The score (0-100) adds, per finding *category*, the weight
of its worst finding (critical 40, high 20, medium 8, low 3, info 0) plus 2 for
each further finding of that category (at most 5 extra), capped at 100.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .dispatch import CONTROL_MAJORS, IRP_MJ_INTERNAL_DEVICE_CONTROL, MAJOR_FUNCTION_TABLE
from .errors import ParseError
from .exposure import EXPOSURE_RESTRICTED, EXPOSURE_WORLD, DeviceExposure, assess_sddl
from .flow import (
    K_FASTIO_IN,
    K_FASTIO_OUT,
    K_TYPE3,
    K_UNSAFE_IN,
    K_UNSAFE_OUT,
    K_USER_BUFFER,
    BranchFacts,
    HandlerFacts,
    normalize_import_name,
)
from .ioctl import IOCTLInfo
from .wdf import WDF_PROBE_FUNCTIONS, WDF_UNSAFE_BUFFER_FUNCTIONS

__all__ = [
    "SEVERITY_CRITICAL", "SEVERITY_HIGH", "SEVERITY_MEDIUM", "SEVERITY_LOW", "SEVERITY_INFO",
    "SEVERITY_ORDER", "LEVEL_NONE", "LEVEL_NOT_ASSESSED", "HandlerInfo", "RiskFinding", "RiskReport", "assess_risk",
    "DANGEROUS_IMPORTS", "DANGEROUS_INTRINSICS", "PROBE_INDICATORS", "severity_rank", "classify_intrinsic",
    "FRAMEWORKS", "level_label", "IntrinsicSite", "INTRINSIC_LABELS",
]

SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITY_INFO = "info"
SEVERITY_ORDER: Tuple[str, ...] = (SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW, SEVERITY_INFO)
LEVEL_NONE = "none"
#: Level used when nothing driver-specific was recovered, so nothing could be assessed.
LEVEL_NOT_ASSESSED = "not assessed"
FRAMEWORKS = ("wdm", "kmdf", "fastio")

_WEIGHTS: Dict[str, int] = {SEVERITY_CRITICAL: 40, SEVERITY_HIGH: 20, SEVERITY_MEDIUM: 8, SEVERITY_LOW: 3, SEVERITY_INFO: 0}

#: Names whose presence in a handler counts as validating user pointers.
PROBE_INDICATORS = frozenset({
    "ProbeForRead", "ProbeForWrite", "MmProbeAndLockPages", "MmUserProbeAddress", "MmHighestUserAddress",
    "MmSecureVirtualMemory", "MmSecureVirtualMemoryEx", "MmProbeAndLockProcessPages",
}) | WDF_PROBE_FUNCTIONS

_HIGH, _MED, _LOW, _INFO = SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW, SEVERITY_INFO

#: Kernel routines that are dangerous when reachable from an IOCTL: name -> (severity
#: when reachable from a user-reachable handler, category, what it does).  When the
#: routine is merely imported the finding is one severity level lower.
DANGEROUS_IMPORTS: Dict[str, Tuple[str, str, str]] = {
    "MmMapIoSpace": (_HIGH, "physical_memory", "maps physical address ranges into system space"),
    "MmMapIoSpaceEx": (_HIGH, "physical_memory", "maps physical address ranges into system space"),
    "MmCopyMemory": (_MED, "physical_memory", "copies from physical or virtual addresses"),
    "MmGetPhysicalAddress": (_LOW, "physical_memory", "translates virtual to physical addresses"),
    "MmGetPhysicalMemoryRanges": (_LOW, "physical_memory", "enumerates physical memory ranges"),
    "MmAllocateContiguousMemory": (_LOW, "physical_memory", "allocates physically contiguous memory"),
    "MmAllocateContiguousMemorySpecifyCache": (_LOW, "physical_memory", "allocates physically contiguous memory"),
    "HalTranslateBusAddress": (_LOW, "physical_memory", "translates bus addresses to physical addresses"),
    "ZwOpenSection": (_MED, "memory_mapping", "opens section objects such as \\Device\\PhysicalMemory"),
    "ZwMapViewOfSection": (_MED, "memory_mapping", "maps section views into an address space"),
    "ZwUnmapViewOfSection": (_LOW, "memory_mapping", "unmaps section views from an address space"),
    "MmMapLockedPagesSpecifyCache": (_LOW, "memory_mapping", "maps MDL pages, into user space when AccessMode is UserMode"),
    "MmMapLockedPages": (_LOW, "memory_mapping", "maps MDL pages, into user space when AccessMode is UserMode"),
    "MmBuildMdlForNonPagedPool": (_LOW, "memory_mapping", "describes non-paged memory with an MDL (often mapped to user mode)"),
    "IoAllocateMdl": (_INFO, "memory_mapping", "allocates MDLs describing arbitrary buffers"),
    "ZwAllocateVirtualMemory": (_MED, "process_memory", "allocates memory in a process address space"),
    "ZwProtectVirtualMemory": (_MED, "process_memory", "changes page protection in a process"),
    "MmCopyVirtualMemory": (_HIGH, "process_memory", "copies memory between processes"),
    "KeStackAttachProcess": (_MED, "process_memory", "attaches to another process address space"),
    "ZwTerminateProcess": (_HIGH, "process_control", "terminates processes from kernel mode"),
    "ZwOpenProcess": (_MED, "process_control", "opens process handles from kernel mode"),
    "ZwOpenThread": (_MED, "process_control", "opens thread handles from kernel mode"),
    "ZwDuplicateObject": (_MED, "process_control", "duplicates handles between processes"),
    "ObOpenObjectByPointer": (_MED, "process_control", "creates handles to kernel objects"),
    "ObReferenceObjectByHandle": (_INFO, "process_control", "resolves handles (dangerous with AccessMode KernelMode on user handles)"),
    "PsLookupProcessByProcessId": (_LOW, "process_control", "resolves process IDs to EPROCESS objects"),
    "PsLookupThreadByThreadId": (_LOW, "process_control", "resolves thread IDs to ETHREAD objects"),
    "KeInsertQueueApc": (_MED, "code_execution", "queues APCs to threads"),
    "ZwLoadDriver": (_MED, "driver_loading", "loads kernel drivers"),
    "ZwCreateFile": (_LOW, "file_access", "opens files with kernel privileges"),
    "IoCreateFile": (_LOW, "file_access", "opens files with kernel privileges"),
    "IoCreateFileEx": (_LOW, "file_access", "opens files with kernel privileges"),
    "ZwWriteFile": (_LOW, "file_access", "writes files with kernel privileges"),
    "ZwDeleteFile": (_MED, "file_access", "deletes files with kernel privileges"),
    "ZwSetValueKey": (_LOW, "registry_access", "writes registry values with kernel privileges"),
    "ZwQuerySystemInformation": (_INFO, "information_disclosure", "returns kernel addresses and system state"),
    "HalSetBusDataByOffset": (_MED, "hardware_access", "writes bus (PCI) configuration space"),
    "HalGetBusDataByOffset": (_LOW, "hardware_access", "reads bus (PCI) configuration space"),
    "WRITE_PORT_UCHAR": (_MED, "port_io", "writes hardware I/O ports"),
    "WRITE_PORT_USHORT": (_MED, "port_io", "writes hardware I/O ports"),
    "WRITE_PORT_ULONG": (_MED, "port_io", "writes hardware I/O ports"),
    "READ_PORT_UCHAR": (_LOW, "port_io", "reads hardware I/O ports"),
    "READ_PORT_USHORT": (_LOW, "port_io", "reads hardware I/O ports"),
    "READ_PORT_ULONG": (_LOW, "port_io", "reads hardware I/O ports"),
    "MmGetSystemRoutineAddress": (_INFO, "dynamic_resolution", "resolves kernel exports at run time, so the import list may be incomplete"),
}

#: CPU-privileged instruction classes (see :func:`classify_intrinsic`).
DANGEROUS_INTRINSICS: Dict[str, Tuple[str, str]] = {
    "msr_write": (_HIGH, "writes model-specific registers (wrmsr), e.g. LSTAR"),
    "msr_read": (_MED, "reads model-specific registers (rdmsr)"),
    "control_register_write": (_HIGH, "writes control registers (CR0/CR3/CR4: SMEP, WP, paging)"),
    "port_write": (_MED, "writes hardware I/O ports (out)"),
    "port_read": (_LOW, "reads hardware I/O ports (in)"),
    "tlb_cache": (_LOW, "flushes TLB entries or caches (invlpg/wbinvd)"),
    "descriptor_table": (_MED, "loads descriptor tables (lgdt/lidt)"),
}
#: Short names of the :data:`DANGEROUS_INTRINSICS` classes for finding titles.
INTRINSIC_LABELS: Dict[str, str] = {
    "msr_write": "MSR write", "msr_read": "MSR read", "control_register_write": "control-register write",
    "port_write": "port output", "port_read": "port input", "tlb_cache": "TLB/cache flush",
    "descriptor_table": "descriptor-table load",
}
_MAX_LISTED_SITES = 8


@dataclass(frozen=True)
class IntrinsicSite:
    """A privileged-instruction intrinsic found anywhere in the image (whole-binary scan)."""

    address: int
    name: str
    function: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.address, bool) or not isinstance(self.address, int) or self.address < 0:
            raise ParseError("IntrinsicSite.address must be a non-negative int")
        if not isinstance(self.name, str) or not isinstance(self.function, str):
            raise ParseError("IntrinsicSite.name and .function must be strings")


def classify_intrinsic(name: str) -> Optional[str]:
    """Map a Binary Ninja intrinsic name (``__wrmsr``, ``__out_dx_al``,
    ``__mov_cr_cr_gpr64`` ...) to a :data:`DANGEROUS_INTRINSICS` class."""
    if not isinstance(name, str):
        return None
    text = name.lower().lstrip("_")
    if text.startswith("wrmsr") or text == "writemsr":
        return "msr_write"
    if text.startswith("rdmsr") or text == "readmsr":
        return "msr_read"
    if text.startswith(("mov_cr_cr", "writecr")):
        return "control_register_write"
    if text in ("msr", "writestatusreg"):  # ARM64 system-register writes
        return "msr_write"
    if text.startswith("out_") or text in ("outbyte", "outword", "outdword"):
        return "port_write"
    if text.startswith("in_") or text in ("inbyte", "inword", "indword"):
        return "port_read"
    if text.startswith(("invlpg", "wbinvd", "invd")):
        return "tlb_cache"
    if text.startswith(("lgdt", "lidt")):
        return "descriptor_table"
    return None


def severity_rank(severity: str) -> int:
    """0 for critical ... 4 for info; unknown severities sort last."""
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)


def _lower(severity: str, steps: int = 1) -> str:
    return SEVERITY_ORDER[min(len(SEVERITY_ORDER) - 1, severity_rank(severity) + steps)]


def _raise(severity: str) -> str:
    return SEVERITY_ORDER[max(0, severity_rank(severity) - 1)]


def _cap(severity: str, cap: str) -> str:
    return severity if severity_rank(severity) >= severity_rank(cap) else cap


def level_label(level: str) -> str:
    """Human wording of a risk level (an info-only report has no risk level)."""
    if level == SEVERITY_INFO:
        return "NONE (informational findings only)"
    if level == LEVEL_NOT_ASSESSED:
        return "NOT ASSESSED (nothing driver-specific was recovered)"
    return level.upper()


@dataclass(frozen=True)
class HandlerInfo:
    """A dispatch routine (WDM), queue/preprocess callback (KMDF) or
    ``FastIoDeviceControl`` (``fastio``) and what it was seen to do."""

    major: int
    address: int
    name: str = ""
    facts: Optional[HandlerFacts] = None
    framework: str = "wdm"  # "wdm" | "kmdf" | "fastio"


@dataclass(frozen=True)
class RiskFinding:
    severity: str
    category: str
    title: str
    detail: str
    ioctl: Optional[int] = None
    address: Optional[int] = None

    def sort_key(self) -> Tuple[int, str, int, int, str]:
        return (
            severity_rank(self.severity),
            self.category,
            -1 if self.ioctl is None else self.ioctl,
            -1 if self.address is None else self.address,
            self.title,
        )


@dataclass(frozen=True)
class RiskReport:
    findings: Tuple[RiskFinding, ...]
    score: int
    level: str

    def counts(self) -> Dict[str, int]:
        result = {severity: 0 for severity in SEVERITY_ORDER}
        for finding in self.findings:
            result[finding.severity] = result.get(finding.severity, 0) + 1
        return result

    def by_category(self, category: str) -> Tuple[RiskFinding, ...]:
        return tuple(f for f in self.findings if f.category == category)


def _normalize_handlers(dispatch_handlers: Mapping[int, Any]) -> List[HandlerInfo]:
    if not isinstance(dispatch_handlers, Mapping):
        raise ParseError("dispatch_handlers must be a mapping of IRP_MJ index to handler")
    result: List[HandlerInfo] = []
    for major, value in dispatch_handlers.items():
        if isinstance(major, bool) or not isinstance(major, int) or major not in MAJOR_FUNCTION_TABLE:
            raise ParseError(f"invalid IRP major function index {major!r}")
        if value is None:
            continue
        values = list(value) if isinstance(value, (list, tuple)) else [value]
        for item in values:
            if item is None:
                continue
            if isinstance(item, HandlerInfo):
                if item.framework not in FRAMEWORKS:
                    raise ParseError(f"unknown handler framework {item.framework[:16]!r}")
                result.append(item)
            elif isinstance(item, int) and not isinstance(item, bool):
                result.append(HandlerInfo(major, item))
            else:
                raise ParseError(f"unsupported handler value for {MAJOR_FUNCTION_TABLE[major]}")
    return result


def _hex(value: int) -> str:
    return f"0x{value:08X}"


def _code_list(infos: Sequence[IOCTLInfo]) -> str:
    return ", ".join(_hex(i.code) for i in infos[:8]) + (" ..." if len(infos) > 8 else "")


def _kinds(kinds: Iterable[str]) -> str:
    labels = {K_TYPE3: "Parameters.DeviceIoControl.Type3InputBuffer", K_USER_BUFFER: "Irp->UserBuffer",
              K_FASTIO_IN: "InputBuffer", K_FASTIO_OUT: "OutputBuffer", K_UNSAFE_IN: "the unsafe input buffer",
              K_UNSAFE_OUT: "the unsafe output buffer"}
    return " and ".join(labels.get(k, k) for k in sorted(kinds))


def _handler_findings(handler: HandlerInfo, neither: Sequence[IOCTLInfo], codes: Sequence[IOCTLInfo],
                      branches: Mapping[int, BranchFacts], internal: bool,
                      pool: Optional[HandlerFacts] = None) -> List[RiskFinding]:
    """Findings of one routine.  Problems come from its own ``facts``; mitigating
    evidence (probes, length comparisons, NULL checks) from ``pool``, the merged
    facts of every routine serving the same major (``facts`` itself by default)."""
    label = MAJOR_FUNCTION_TABLE[handler.major]
    if handler.framework == "fastio":
        label = "FastIoDeviceControl"
    where = handler.name or f"0x{handler.address:x}"
    facts = handler.facts
    if facts is None:
        return [RiskFinding(
            SEVERITY_INFO, "handler_not_analyzed", f"{label} handler not analysed",
            f"{where} could not be analysed, so METHOD_NEITHER buffer handling was not checked.",
            address=handler.address,
        )]
    if pool is None:
        pool = facts
    names = facts.referenced_names
    probes = sorted(pool.referenced_names & PROBE_INDICATORS)
    any_probe = bool(probes) or pool.inline_probe
    own_probes = sorted(names & PROBE_INDICATORS)
    findings: List[RiskFinding] = []
    neither_codes = _code_list(neither) if neither else "none recovered"
    if handler.framework == "fastio":
        # Fast I/O receives the caller's buffers directly: every code behaves like METHOD_NEITHER.
        unprobed = facts.unprobed_sources & {K_FASTIO_IN, K_FASTIO_OUT}
        if unprobed and not any_probe:
            findings.append(RiskFinding(
                SEVERITY_CRITICAL, "unvalidated_user_buffer", f"Unprobed fast I/O buffer in {where}",
                f"{where} uses {_kinds(unprobed)} of FastIoDeviceControl, which are raw user-mode pointers for "
                f"every IOCTL ({_code_list(codes) if codes else 'no codes recovered'}), and no ProbeForRead/"
                f"ProbeForWrite was seen on that path.",
                address=handler.address,
            ))
        elif unprobed:
            findings.append(RiskFinding(
                SEVERITY_HIGH, "probe_not_on_path", f"Fast I/O buffer used without a probe on its path in {where}",
                f"{where} uses {_kinds(unprobed)} on a call path without ProbeForRead/ProbeForWrite; the probes "
                f"that were seen ({', '.join(probes) or 'inline checks'}) are in other code paths.",
                address=handler.address,
            ))
    elif handler.framework == "kmdf":
        unsafe = sorted(names & WDF_UNSAFE_BUFFER_FUNCTIONS)
        if unsafe and not any_probe:
            findings.append(RiskFinding(
                SEVERITY_CRITICAL, "unvalidated_user_buffer", f"Unprobed METHOD_NEITHER buffer in {where}",
                f"{where} calls {', '.join(unsafe)} but no WdfRequestProbeAndLockUserBufferFor*/ProbeFor* call "
                f"was seen; raw user pointers for {neither_codes} may be dereferenced unchecked.",
                address=handler.address,
            ))
        unsafe_paths = facts.unprobed_sources & {K_UNSAFE_IN, K_UNSAFE_OUT} if facts.path_tracked else frozenset()
        if unsafe and any_probe and unsafe_paths:
            findings.append(RiskFinding(
                SEVERITY_HIGH, "probe_not_on_path", f"Unsafe KMDF buffer used without a probe on its path in {where}",
                f"{where} uses {_kinds(unsafe_paths)} on a call path without WdfRequestProbeAndLockUserBufferFor*/"
                f"ProbeFor*; the probes that were seen are in other code paths.",
                address=handler.address,
            ))
        raw = facts.unprobed_sources & {K_TYPE3, K_USER_BUFFER} if facts.path_tracked else frozenset()
        if raw:
            findings.append(RiskFinding(
                SEVERITY_CRITICAL if not any_probe else SEVERITY_HIGH, "unvalidated_user_buffer",
                f"Unprobed raw IRP buffer in {where}",
                f"{where} reads {_kinds(raw)} of the IRP returned by WdfRequestWdmGetIrp (or a KMDF request "
                f"parameter) on a path without ProbeForRead/ProbeForWrite.",
                address=handler.address,
            ))
        if "WdfRequestWdmGetIrp" in names and not raw:
            findings.append(RiskFinding(
                SEVERITY_MEDIUM, "raw_irp_access", f"Raw IRP access in {where}",
                f"{where} calls WdfRequestWdmGetIrp; check whether Irp->UserBuffer or Type3InputBuffer "
                f"is used for {neither_codes} without probing.",
                address=handler.address,
            ))
        if facts.zero_min_size_retrievals:
            findings.append(RiskFinding(
                SEVERITY_MEDIUM if not pool.compares_length else SEVERITY_LOW, "buffer_length_unchecked",
                f"Request buffer retrieved with MinimumRequiredSize 0 in {where}",
                f"{where} calls {', '.join(sorted(facts.zero_min_size_retrievals))} with MinimumRequiredSize 0, "
                f"so buffers of any length (including empty ones) are accepted"
                + ("" if pool.compares_length else " and no comparison of the returned length was seen") + ".",
                address=handler.address,
            ))
    if handler.framework == "wdm":
        reads = set()
        if facts.reads_type3_input_buffer:
            reads.add(K_TYPE3)
        if facts.reads_user_buffer:
            reads.add(K_USER_BUFFER)
        if handler.framework == "wdm":
            if facts.path_tracked:
                unprobed = facts.unprobed_sources & {K_TYPE3, K_USER_BUFFER}
            else:
                unprobed = frozenset(reads) if not any_probe else frozenset()
            if unprobed and not any_probe:
                why = (f"METHOD_NEITHER IOCTLs ({neither_codes}) pass these pointers unvalidated"
                       if neither else "these fields hold the caller's raw user-mode pointers whatever the transfer "
                                       "method (no METHOD_NEITHER code was recovered)")
                findings.append(RiskFinding(
                    SEVERITY_CRITICAL, "unvalidated_user_buffer",
                    f"Unvalidated UserBuffer in METHOD_NEITHER handler {where}" if neither else
                    f"Raw user pointer read without a probe in {where}",
                    f"{where} reads {_kinds(unprobed)} but references no ProbeForRead/ProbeForWrite/"
                    f"MmUserProbeAddress check; {why}, which can give arbitrary kernel read/write.",
                    address=handler.address,
                ))
            elif unprobed:
                findings.append(RiskFinding(
                    SEVERITY_HIGH, "probe_not_on_path", f"User buffer read without a probe on its path in {where}",
                    f"{where} reads {_kinds(unprobed)} on a call path that has no ProbeForRead/ProbeForWrite; the "
                    f"probes that were seen ({', '.join(probes) or 'inline user-address checks'}) are in unrelated "
                    f"code paths, so METHOD_NEITHER IOCTLs ({neither_codes}) may still reach unvalidated pointers.",
                    address=handler.address,
                ))
            elif not reads and not any_probe and neither:
                findings.append(RiskFinding(
                    SEVERITY_MEDIUM, "no_probe_observed", f"No user-buffer probe observed in {where}",
                    f"METHOD_NEITHER IOCTLs ({neither_codes}) are handled but no ProbeForRead/ProbeForWrite was "
                    f"seen in the analysed code; buffers may be validated in code that was not followed.",
                    address=handler.address,
                ))
            if facts.path_tracked and reads and any_probe and probes:
                mismatch = []
                if K_TYPE3 in reads and pool.probed_kinds and K_TYPE3 not in pool.probed_kinds:
                    mismatch.append("Type3InputBuffer is not the pointer passed to the probe")
                if K_USER_BUFFER in reads and pool.probed_kinds and K_USER_BUFFER not in pool.probed_kinds:
                    mismatch.append("Irp->UserBuffer is not the pointer passed to the probe")
                if mismatch:
                    findings.append(RiskFinding(
                        SEVERITY_LOW, "probe_pairing", f"Probe does not cover every user buffer in {where}",
                        f"{where}: {'; '.join(mismatch)} (ProbeForRead should validate the input buffer and "
                        f"ProbeForWrite the output buffer).",
                        address=handler.address,
                    ))
    if own_probes or facts.inline_probe:
        findings.append(RiskFinding(
            SEVERITY_INFO, "probe_observed", f"User-buffer probing referenced by {where}",
            f"{where} references {', '.join(own_probes) or 'inline user-address checks'}; verify every "
            f"METHOD_NEITHER path probes before use.",
            address=handler.address,
        ))
    if "MmIsAddressValid" in names:
        findings.append(RiskFinding(
            SEVERITY_LOW, "weak_validation", f"MmIsAddressValid used by {where}",
            "MmIsAddressValid only reports whether an access would fault right now; it does not validate "
            "that a pointer is a user-mode address and is not a substitute for probing.",
            address=handler.address,
        ))
    if handler.framework != "fastio":
        findings.extend(_buffered_findings(handler, where, facts, codes, branches, pool))
    if internal:
        findings = [RiskFinding(_cap(f.severity, SEVERITY_LOW), f.category, f.title,
                                f.detail + " (IRP_MJ_INTERNAL_DEVICE_CONTROL: kernel-mode callers only.)",
                                f.ioctl, f.address) if f.category != "handler_not_analyzed" else f
                    for f in findings]
    return findings


def _buffered_findings(handler: HandlerInfo, where: str, facts: HandlerFacts, codes: Sequence[IOCTLInfo],
                       branches: Mapping[int, BranchFacts], pool: Optional[HandlerFacts] = None) -> List[RiskFinding]:
    pool = facts if pool is None else pool
    findings: List[RiskFinding] = []
    buffered = [i for i in codes if not i.is_method_neither]
    if facts.copies_with_user_length and not pool.compares_length:
        findings.append(RiskFinding(
            SEVERITY_HIGH, "copy_length_from_user", f"Copy length taken from the request in {where}",
            f"{where} passes InputBufferLength/OutputBufferLength straight to a memory copy routine and no "
            f"comparison of these lengths was seen; check for buffer overflows into fixed-size destinations.",
            address=handler.address,
        ))
    if facts.reads_system_buffer and not pool.compares_length and (buffered or not codes):
        affected = [i for i in buffered if branches.get(i.code) is not None and branches[i.code].uses_system_buffer]
        listed = _code_list(affected or buffered) if (affected or buffered) else "the recovered IOCTLs"
        findings.append(RiskFinding(
            SEVERITY_MEDIUM, "system_buffer_unchecked", f"SystemBuffer used without a length check in {where}",
            f"{where} uses Irp->AssociatedIrp.SystemBuffer but never compares InputBufferLength or "
            f"OutputBufferLength ({listed}); short buffers can cause out-of-bounds pool access.",
            address=handler.address,
        ))
    elif facts.reads_system_buffer and pool.compares_length:
        unchecked = [i for i in buffered if (b := branches.get(i.code)) is not None and b.uses_system_buffer
                     and not b.input_length_checks and not b.output_length_checks]
        if unchecked:
            findings.append(RiskFinding(
                SEVERITY_LOW, "system_buffer_unchecked", f"IOCTL branches use SystemBuffer without their own "
                f"length check in {where}",
                f"The branches handling {_code_list(unchecked)} use SystemBuffer and contain no length comparison; "
                f"verify the check made elsewhere in {where} covers them.",
                address=handler.address,
            ))
    if facts.information_from_length and not pool.compares_output_length:
        findings.append(RiskFinding(
            SEVERITY_MEDIUM, "information_from_length", f"IoStatus.Information set from a request length in {where}",
            f"{where} sets Irp->IoStatus.Information from InputBufferLength/OutputBufferLength without bounding "
            f"it; for METHOD_BUFFERED the I/O manager copies that many bytes of SystemBuffer back to the caller "
            f"(kernel memory disclosure).",
            address=handler.address,
        ))
    direct = [i for i in codes if i.is_direct]
    if facts.reads_mdl_address and not pool.mdl_null_checked and (direct or not codes):
        findings.append(RiskFinding(
            SEVERITY_LOW, "mdl_null_check", f"Irp->MdlAddress used without a NULL check in {where}",
            f"{where} uses Irp->MdlAddress but never compares it with NULL; for METHOD_IN/OUT_DIRECT requests "
            f"with a zero-length buffer the MDL is NULL (MmGetSystemAddressForMdlSafe(NULL) crashes).",
            address=handler.address,
        ))
    return findings


def _score(findings: Sequence[RiskFinding]) -> int:
    per_category: Dict[str, List[RiskFinding]] = {}
    for finding in findings:
        per_category.setdefault(finding.category, []).append(finding)
    total = 0
    for items in per_category.values():
        worst = min(items, key=lambda f: severity_rank(f.severity))
        weight = _WEIGHTS.get(worst.severity, 0)
        if weight:
            total += weight + 2 * min(5, len(items) - 1)
    return min(100, total)


def _world_writable(sddl: str) -> bool:
    """``True`` when the low-privileged principals of ``sddl`` get write access (the
    rights of the other ACEs, e.g. ``GA`` for SYSTEM, do not count)."""
    try:
        return assess_sddl(sddl).low_privilege_access == "write"
    except ParseError:
        return False


def _exposure_findings(exposure: DeviceExposure) -> List[RiskFinding]:
    findings: List[RiskFinding] = []
    if exposure.devices or exposure.links:
        paths = ", ".join(exposure.user_paths) or "no DOS link resolved"
        findings.append(RiskFinding(
            SEVERITY_INFO, "device_exposure", "Device objects and symbolic links",
            f"Devices: {', '.join(exposure.devices) or 'unnamed'}; links: {', '.join(exposure.links) or 'none'}; "
            f"open from user mode as {paths}. Exposure: {exposure.level}"
            + (f" ({'; '.join(exposure.reasons)})" if exposure.reasons else "") + ".",
        ))
    for sddl in exposure.world_sddl:
        writable = _world_writable(sddl)
        findings.append(RiskFinding(
            SEVERITY_HIGH if writable else SEVERITY_MEDIUM, "world_accessible_device",
            "Device security descriptor admits non-administrators",
            f"SDDL {sddl[:200]} grants access to Everyone/Users/Authenticated Users, so low-privileged processes "
            f"can open the device and send IOCTLs.",
        ))
    if exposure.default_security and not exposure.world_sddl:
        findings.append(RiskFinding(
            SEVERITY_MEDIUM, "world_accessible_device", "Named device without an explicit security descriptor",
            f"{', '.join(exposure.devices) or 'A device'} is created with IoCreateDevice and no SDDL "
            f"(IoCreateDeviceSecure/WdmlibIoCreateDeviceSecure) or security call was seen; the default security "
            f"descriptor normally lets ordinary users open the device.",
        ))
    for name in exposure.missing_secure_open:
        findings.append(RiskFinding(
            SEVERITY_MEDIUM, "missing_secure_open", f"{name[:100]} created without FILE_DEVICE_SECURE_OPEN",
            f"IoCreateDevice for {name[:100]} does not set FILE_DEVICE_SECURE_OPEN, so opens of names below the "
            f"device (\\Device\\X\\anything) bypass the device's security descriptor unless the driver rejects them.",
        ))
    return findings


def _image_intrinsic_findings(image_intrinsics: Iterable[IntrinsicSite], reachable: Set[str]) -> List[RiskFinding]:
    """One lowered finding per privileged-instruction class present in the image but
    not seen in a user-reachable handler graph."""
    if isinstance(image_intrinsics, (str, bytes)) or not isinstance(image_intrinsics, Iterable):
        raise ParseError("image_intrinsics must be a sequence of IntrinsicSite")
    by_kind: Dict[str, Set[IntrinsicSite]] = {}
    for site in image_intrinsics:
        if not isinstance(site, IntrinsicSite):
            raise ParseError("image_intrinsics must contain IntrinsicSite objects")
        kind = classify_intrinsic(site.name)
        if kind is not None and kind not in reachable:
            by_kind.setdefault(kind, set()).add(site)
    findings: List[RiskFinding] = []
    for kind in sorted(by_kind):
        sites = sorted(by_kind[kind], key=lambda s: (s.address, s.name, s.function))
        severity, what = DANGEROUS_INTRINSICS[kind]
        listed = ", ".join(f"0x{s.address:x}" + (f" ({s.function[:64]})" if s.function else "")
                           for s in sites[:_MAX_LISTED_SITES]) + (" ..." if len(sites) > _MAX_LISTED_SITES else "")
        findings.append(RiskFinding(
            _lower(severity), "cpu_privileged", f"Privileged instruction ({INTRINSIC_LABELS[kind]}) in the image",
            f"The driver {what} at {listed} ({len(sites)} site(s)); it was not seen in an analysed user-reachable "
            f"IOCTL handler call graph (it may be in DriverEntry, an internal-only handler or a helper beyond the "
            f"call depth), so review whether an IOCTL path reaches it.",
            address=sites[0].address,
        ))
    return findings


def assess_risk(
    ioctls: Sequence[IOCTLInfo],
    dispatch_handlers: Mapping[int, Any],
    *,
    imports: Iterable[str] = (),
    code_majors: Optional[Mapping[int, Iterable[int]]] = None,
    handler_codes: Optional[Mapping[int, Iterable[int]]] = None,
    branches: Optional[Mapping[int, BranchFacts]] = None,
    exposure: Optional[DeviceExposure] = None,
    method_unchecked: bool = False,
    runtime_routines: Iterable[str] = (),
    probes_outside_try: Sequence[Tuple[int, str]] = (),
    image_intrinsics: Iterable[IntrinsicSite] = (),
) -> "RiskReport":
    """Assess decoded IOCTLs, control-code handlers and (optionally) imported routines.

    ``dispatch_handlers`` maps ``IRP_MJ_*`` indices to :class:`HandlerInfo` objects
    (several per major are allowed), or bare handler addresses.  KMDF callbacks are
    supplied under ``IRP_MJ_DEVICE_CONTROL`` with ``framework="kmdf"`` and
    ``FastIoDeviceControl`` with ``framework="fastio"``.

    Optional context: ``code_majors`` (code -> majors whose handlers compare it;
    codes seen only under ``IRP_MJ_INTERNAL_DEVICE_CONTROL`` cannot be sent from
    user mode), ``handler_codes`` (handler address -> its codes), ``branches``
    (code -> facts of the branch handling it), the device ``exposure``,
    ``method_unchecked`` (dispatch on the function number only),
    ``runtime_routines`` (names resolved through ``MmGetSystemRoutineAddress``),
    ``probes_outside_try`` (``(address, routine)`` probes not inside ``__try``) and
    ``image_intrinsics`` (:class:`IntrinsicSite` objects from a whole-binary scan:
    privileged instructions not seen in a user-reachable handler graph are reported
    one severity level lower, like imported routines).  Output is deterministic.
    """
    if isinstance(ioctls, (str, bytes)) or not isinstance(ioctls, Iterable):
        raise ParseError("ioctls must be a sequence of IOCTLInfo")
    unique: Dict[int, IOCTLInfo] = {}
    for item in ioctls:
        if not isinstance(item, IOCTLInfo):
            raise ParseError("ioctls must contain IOCTLInfo objects")
        unique.setdefault(item.code, item)
    decoded = [unique[code] for code in sorted(unique)]
    handlers = _normalize_handlers(dispatch_handlers)
    branches = dict(branches or {})
    findings: List[RiskFinding] = []

    def internal_only(info: IOCTLInfo) -> bool:
        if code_majors is None:
            return False
        majors = set(code_majors.get(info.code, ()))
        return bool(majors) and majors <= {IRP_MJ_INTERNAL_DEVICE_CONTROL}

    reachable = [info for info in decoded if not internal_only(info)]
    internal = [info for info in decoded if internal_only(info)]
    exposure_level = exposure.level if exposure is not None else None
    for info in internal:
        findings.append(RiskFinding(
            SEVERITY_INFO, "internal_ioctl", f"Internal IOCTL {_hex(info.code)} (kernel-mode callers only)",
            f"{info.ctl_code_expression()} is handled only by IRP_MJ_INTERNAL_DEVICE_CONTROL code; user mode cannot "
            f"send it (DeviceIoControl always produces IRP_MJ_DEVICE_CONTROL).",
            ioctl=info.code,
        ))
    neither = [info for info in reachable if info.is_method_neither]
    for info in neither:
        known = info.known_names
        possible = info.possible_names
        severity = SEVERITY_MEDIUM if known else SEVERITY_HIGH
        note = ""
        if known:
            note = " This is a documented Microsoft code; review how this driver handles it."
        elif possible:
            note = (f" The value matches {possible[0]} (possible SDK name (shared/vendor range)), but vendor drivers "
                    f"use this range for their own codes, so it is treated as a vendor code.")
        findings.append(RiskFinding(
            severity, "method_neither",
            f"METHOD_NEITHER IOCTL {_hex(info.code)}" + (f" ({known[0]})" if known else ""),
            f"{info.ctl_code_expression()}: the I/O manager passes the caller's raw user-mode pointers "
            f"(Type3InputBuffer / Irp->UserBuffer) without validation; unless the handler probes them inside "
            f"__try/__except this can become an arbitrary kernel read/write primitive." + note,
            ioctl=info.code,
        ))
    for info in reachable:
        if not info.is_any_access:
            continue
        severity = SEVERITY_MEDIUM if info.is_method_neither else SEVERITY_LOW
        note = "access control rests entirely on the device object's security descriptor"
        if info.is_known:
            severity, note = SEVERITY_INFO, "a documented Microsoft code that is FILE_ANY_ACCESS by design"
        elif exposure_level == EXPOSURE_WORLD:
            severity = _raise(severity)
            note = "the device is reachable by non-administrators (see the device exposure findings)"
        elif exposure_level == EXPOSURE_RESTRICTED:
            severity = SEVERITY_INFO
            note = "only privileged principals can open the device according to its SDDL"
        findings.append(RiskFinding(
            severity, "file_any_access", f"FILE_ANY_ACCESS IOCTL {_hex(info.code)}",
            f"{info.ctl_code_expression()}: any caller holding a handle to the device may send this request; {note}.",
            ioctl=info.code,
        ))
    if method_unchecked:
        findings.append(RiskFinding(
            SEVERITY_MEDIUM, "method_not_validated", "IOCTLs dispatched on the function number only",
            "The handler compares ((IoControlCode >> 2) & 0xFFF) and never checks the transfer-method bits, so a "
            "caller can pick METHOD_NEITHER for any of these functions and hand the driver raw user pointers.",
        ))

    control_handlers: List[HandlerInfo] = []
    seen: Set[Tuple[int, str]] = set()
    for major in CONTROL_MAJORS:  # FSCTL and IOCTL handlers; a shared routine is assessed once
        for handler in handlers:
            if handler.major == major and (handler.address, handler.framework) not in seen:
                seen.add((handler.address, handler.framework))
                control_handlers.append(handler)
    codes_of: Dict[int, List[IOCTLInfo]] = {}
    if handler_codes is not None:
        for address, values in handler_codes.items():
            codes_of[address] = [unique[c] for c in sorted(set(values)) if c in unique]
    # Routines of one major and framework serve the same requests: pool their mitigations and codes.
    pools: Dict[Tuple[int, str], HandlerFacts] = {}
    group_codes: Dict[Tuple[int, str], Set[int]] = {}
    for handler in handlers:
        group = (handler.major, handler.framework)
        if handler.facts is not None:
            pools[group] = handler.facts if group not in pools else pools[group].merge(handler.facts)
        group_codes.setdefault(group, set()).update(i.code for i in codes_of.get(handler.address, ()))
    if control_handlers:
        for handler in control_handlers:
            group = (handler.major, handler.framework)
            if handler_codes is None:
                mine = decoded
            else:
                mine = codes_of.get(handler.address, []) or [unique[c] for c in sorted(group_codes.get(group, ()))]
            handler_neither = list(mine) if handler.framework == "fastio" else [i for i in mine if i.is_method_neither]
            facts = handler.facts
            if facts is None:
                if neither or handler_neither:
                    findings.extend(_handler_findings(handler, handler_neither, mine, branches, False))
                continue
            interesting = (
                bool(handler_neither) or (handler_codes is None and bool(neither))
                or (facts.path_tracked and bool(facts.unprobed_sources)) or facts.reads_system_buffer
                or facts.copies_with_user_length or facts.information_from_length or facts.reads_mdl_address
                or bool(facts.zero_min_size_retrievals) or handler.framework == "fastio"
                or bool(facts.referenced_names & WDF_UNSAFE_BUFFER_FUNCTIONS)
            )
            if interesting:
                findings.extend(_handler_findings(handler, handler_neither, list(mine), branches,
                                                  handler.major == IRP_MJ_INTERNAL_DEVICE_CONTROL,
                                                  pools.get(group, facts)))
    elif neither:
        findings.append(RiskFinding(
            SEVERITY_INFO, "handler_not_found", "No control-code handler identified",
            "METHOD_NEITHER codes were found but no IRP_MJ_DEVICE_CONTROL / INTERNAL_DEVICE_CONTROL / "
            "FILE_SYSTEM_CONTROL handler, EvtIoDeviceControl callback or FastIoDeviceControl routine was "
            "identified, so buffer validation was not checked.",
        ))
    if not decoded and control_handlers:
        for handler in control_handlers:
            findings.append(RiskFinding(
                SEVERITY_INFO, "no_ioctls_recovered", "No IOCTL codes recovered",
                f"A {MAJOR_FUNCTION_TABLE[handler.major] if handler.framework != 'fastio' else 'FastIoDeviceControl'} "
                f"handler exists at 0x{handler.address:x} but no IOCTL constants were recovered from it (codes may be "
                f"computed or handled in unanalysed callees).",
                address=handler.address,
            ))
    for address, routine in sorted(set(probes_outside_try)):
        findings.append(RiskFinding(
            SEVERITY_MEDIUM, "probe_outside_try", f"{routine} outside __try/__except",
            f"{routine} at 0x{address:x} is not inside a __try/__except block of its function; an invalid user "
            f"pointer raises an exception that bugchecks the system unless a caller handles it.",
            address=address,
        ))

    # Dangerous capabilities: escalated when reachable from a user-reachable handler graph.
    reachable_names: Dict[str, str] = {}
    reachable_intrinsics: Dict[str, Tuple[str, int]] = {}
    for handler in control_handlers:
        if handler.facts is None or handler.major == IRP_MJ_INTERNAL_DEVICE_CONTROL:
            continue
        where = handler.name or f"0x{handler.address:x}"
        for name in handler.facts.referenced_names:
            reachable_names.setdefault(name, where)
        for intrinsic in handler.facts.intrinsics:
            kind = classify_intrinsic(intrinsic)
            if kind is not None:
                reachable_intrinsics.setdefault(kind, (where, handler.address))
    seen_imports: Set[str] = set()
    for raw in list(imports):
        name = normalize_import_name(raw)
        if not name or name in seen_imports:
            continue
        seen_imports.add(name)
        entry = DANGEROUS_IMPORTS.get(name)
        if entry is None:
            continue
        severity, category, what = entry
        handler_name = reachable_names.get(name)
        if handler_name is not None:
            findings.append(RiskFinding(
                severity, category, f"Calls {name} from IOCTL handler {handler_name}",
                f"{name} {what}; it is referenced in the call graph of {handler_name}, so user-mode requests may "
                f"control its arguments.",
            ))
        else:
            findings.append(RiskFinding(
                _lower(severity), category, f"Imports {name}",
                f"The driver imports {name}, which {what}; it was not seen in the analysed IOCTL handler call "
                f"graph, so review whether it is reachable from an IOCTL path.",
            ))
    for routine in sorted({normalize_import_name(r) for r in runtime_routines} - seen_imports - {""}):
        entry = DANGEROUS_IMPORTS.get(routine)
        if entry is None:
            continue
        severity, category, what = entry
        findings.append(RiskFinding(
            _lower(severity), category, f"Resolves {routine} at run time",
            f"The string {routine} is passed to MmGetSystemRoutineAddress (or stored for it); {routine} {what}.",
        ))
    for kind, (where, address) in sorted(reachable_intrinsics.items()):
        severity, what = DANGEROUS_INTRINSICS[kind]
        findings.append(RiskFinding(
            severity, "cpu_privileged", f"Privileged instruction ({INTRINSIC_LABELS[kind]}) in IOCTL handler {where}",
            f"The call graph of {where} {what}; with attacker-controlled operands this is a direct kernel "
            f"compromise primitive.",
            address=address,
        ))
    findings.extend(_image_intrinsic_findings(image_intrinsics, set(reachable_intrinsics)))
    if exposure is not None:
        findings.extend(_exposure_findings(exposure))

    ordered = tuple(sorted(findings, key=RiskFinding.sort_key))
    level = LEVEL_NONE
    if ordered:
        level = min((f.severity for f in ordered), key=severity_rank)
    return RiskReport(findings=ordered, score=_score(ordered), level=level)
