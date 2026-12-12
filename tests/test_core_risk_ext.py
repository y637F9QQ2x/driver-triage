"""Risk engine: internal IOCTLs, path-tracked probes, buffered checks, exposure, reachability, intrinsics."""

from __future__ import annotations

import pytest

from driver_triage.core.errors import ParseError
from driver_triage.core.exposure import DeviceExposure
from driver_triage.core.flow import BranchFacts, HandlerFacts
from driver_triage.core.ioctl import decode_ioctl
from driver_triage.core.risk import (
    LEVEL_NOT_ASSESSED,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    HandlerInfo,
    assess_risk,
    classify_intrinsic,
    level_label,
)

NEITHER = decode_ioctl(0x222003)
BUFFERED = decode_ioctl(0x222000)
DIRECT = decode_ioctl(0x222005)
FSCTL_NEITHER = decode_ioctl(0x00090073)  # FSCTL_GET_RETRIEVAL_POINTERS (documented)
DISK_GEOMETRY = decode_ioctl(0x00070000)  # IOCTL_DISK_GET_DRIVE_GEOMETRY (FILE_ANY_ACCESS, documented)


def tracked(**kwargs):
    return HandlerFacts(path_tracked=True, **kwargs)


def cats(report):
    return {(f.category, f.severity) for f in report.findings}


def test_internal_only_codes_are_informational():
    handler = HandlerInfo(15, 0x1500, "InternalDispatch", tracked(reads_type3_input_buffer=True,
                                                                   unprobed_sources=frozenset({"type3"})))
    report = assess_risk([NEITHER], {15: handler}, code_majors={0x222003: {15}})
    assert report.by_category("method_neither") == () and report.by_category("file_any_access") == ()
    assert report.by_category("internal_ioctl")[0].severity == SEVERITY_INFO
    critical = report.by_category("unvalidated_user_buffer")
    assert critical and critical[0].severity == SEVERITY_LOW and "kernel-mode callers only" in critical[0].detail
    both = assess_risk([NEITHER], {}, code_majors={0x222003: {14, 15}})
    assert both.by_category("method_neither")


def test_path_tracked_unprobed_with_probe_elsewhere_is_high():
    facts = tracked(reads_type3_input_buffer=True, unprobed_sources=frozenset({"type3"}),
                    referenced_names=frozenset({"ProbeForRead"}))
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 0x1200, "Dispatch", facts)})
    assert report.by_category("probe_not_on_path")[0].severity == SEVERITY_HIGH
    assert not report.by_category("unvalidated_user_buffer")
    covered = tracked(reads_type3_input_buffer=True, referenced_names=frozenset({"ProbeForRead"}),
                      probed_kinds=frozenset({"type3"}))
    assert not assess_risk([NEITHER], {14: HandlerInfo(14, 0x1200, "D", covered)}).by_category("probe_not_on_path")
    no_probe = tracked(reads_type3_input_buffer=True, unprobed_sources=frozenset({"type3"}))
    assert assess_risk([BUFFERED], {14: HandlerInfo(14, 1, "D", no_probe)}).by_category(
        "unvalidated_user_buffer")[0].severity == SEVERITY_CRITICAL  # Type3InputBuffer read even without NEITHER codes


def test_probe_pairing_and_inline_probe():
    facts = tracked(reads_type3_input_buffer=True, reads_user_buffer=True, referenced_names=frozenset({"ProbeForRead"}),
                    probed_kinds=frozenset({"type3"}))
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 1, "D", facts)})
    assert report.by_category("probe_pairing")[0].severity == SEVERITY_LOW
    inline = tracked(reads_type3_input_buffer=True, inline_probe=True)
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 1, "D", inline)})
    assert "inline user-address checks" in report.by_category("probe_observed")[0].detail
    assert not report.by_category("no_probe_observed")


def test_fastio_handler_treats_all_codes_as_neither():
    facts = tracked(unprobed_sources=frozenset({"fastio_input"}), user_pointer_sources=frozenset({"fastio_input"}))
    report = assess_risk([BUFFERED], {14: HandlerInfo(14, 0x3000, "FastIoDeviceControl", facts, "fastio")},
                         handler_codes={0x3000: [0x222000]})
    critical = report.by_category("unvalidated_user_buffer")[0]
    assert critical.severity == SEVERITY_CRITICAL and "0x00222000" in critical.detail
    probed = tracked(unprobed_sources=frozenset({"fastio_output"}), referenced_names=frozenset({"ProbeForWrite"}))
    report = assess_risk([], {14: HandlerInfo(14, 0x3000, "F", probed, "fastio")})
    assert report.by_category("probe_not_on_path")[0].severity == SEVERITY_HIGH
    assert report.by_category("no_ioctls_recovered")


def test_kmdf_raw_irp_zero_min_size_and_unsafe():
    facts = tracked(unprobed_sources=frozenset({"user_buffer"}), referenced_names=frozenset({"WdfRequestWdmGetIrp"}),
                    zero_min_size_retrievals=frozenset({"WdfRequestRetrieveInputBuffer"}))
    report = assess_risk([BUFFERED], {14: HandlerInfo(14, 0x2000, "EvtIoDeviceControl", facts, "kmdf")})
    assert report.by_category("unvalidated_user_buffer")[0].severity == SEVERITY_CRITICAL
    assert not report.by_category("raw_irp_access")
    assert report.by_category("buffer_length_unchecked")[0].severity == SEVERITY_MEDIUM
    checked = tracked(zero_min_size_retrievals=frozenset({"WdfRequestRetrieveOutputBuffer"}), compares_output_length=True)
    report = assess_risk([BUFFERED], {14: HandlerInfo(14, 0x2000, "E", checked, "kmdf")})
    assert report.by_category("buffer_length_unchecked")[0].severity == SEVERITY_LOW


def test_buffered_and_direct_checks():
    facts = tracked(reads_system_buffer=True, copies_with_user_length=True, information_from_length=True,
                    reads_mdl_address=True)
    branches = {0x222000: BranchFacts(uses_system_buffer=True)}
    report = assess_risk([BUFFERED, DIRECT], {14: HandlerInfo(14, 1, "D", facts)}, branches=branches)
    assert {("copy_length_from_user", SEVERITY_HIGH), ("system_buffer_unchecked", SEVERITY_MEDIUM),
            ("information_from_length", SEVERITY_MEDIUM), ("mdl_null_check", SEVERITY_LOW)} <= cats(report)
    assert "0x00222000" in report.by_category("system_buffer_unchecked")[0].detail
    checked = tracked(reads_system_buffer=True, compares_input_length=True, mdl_null_checked=True,
                      reads_mdl_address=True)
    branchy = {0x222000: BranchFacts(uses_system_buffer=True)}
    report = assess_risk([BUFFERED, DIRECT], {14: HandlerInfo(14, 1, "D", checked)}, branches=branchy)
    (low,) = report.by_category("system_buffer_unchecked")
    assert low.severity == SEVERITY_LOW and "0x00222000" in low.detail
    assert not report.by_category("mdl_null_check")


def test_documented_codes_and_exposure_scaling():
    report = assess_risk([FSCTL_NEITHER, DISK_GEOMETRY], {})
    neither = report.by_category("method_neither")[0]
    assert neither.severity == SEVERITY_MEDIUM and "FSCTL_GET_RETRIEVAL_POINTERS" in neither.title
    assert {f.severity for f in report.by_category("file_any_access")} == {SEVERITY_INFO}
    world = DeviceExposure(level="world", devices=("\\Device\\DemoDrv",), links=("\\DosDevices\\DemoDrv",),
                           user_paths=("\\\\.\\DemoDrv",), default_security=True,
                           missing_secure_open=("\\Device\\DemoDrv",), reasons=("named device",))
    report = assess_risk([NEITHER, BUFFERED], {}, exposure=world)
    any_access = {f.ioctl: f.severity for f in report.by_category("file_any_access")}
    assert any_access == {0x222003: SEVERITY_HIGH, 0x222000: SEVERITY_MEDIUM}
    assert report.by_category("world_accessible_device")[0].severity == SEVERITY_MEDIUM
    assert report.by_category("missing_secure_open")[0].severity == SEVERITY_MEDIUM
    assert "\\\\.\\DemoDrv" in report.by_category("device_exposure")[0].detail
    restricted = DeviceExposure(level="restricted", sddl=("D:P(A;;GA;;;SY)",))
    report = assess_risk([NEITHER], {}, exposure=restricted)
    assert report.by_category("file_any_access")[0].severity == SEVERITY_INFO
    assert not report.by_category("device_exposure")
    sddl = DeviceExposure(level="world", sddl=("D:P(A;;GR;;;WD)", "D:P(A;;GA;;;WD)"),
                          world_sddl=("D:P(A;;GR;;;WD)", "D:P(A;;GA;;;WD)"))
    assert {f.severity for f in assess_risk([], {}, exposure=sddl).by_category("world_accessible_device")} == {
        SEVERITY_MEDIUM, SEVERITY_HIGH}


@pytest.mark.parametrize("sddl,severity", [
    ("D:P(A;;GA;;;WD)", SEVERITY_HIGH),
    ("D:P(A;;GR;;;WD)", SEVERITY_MEDIUM),
    ("D:P(A;;GA;;;SY)(A;;GRGWGX;;;WD)", SEVERITY_HIGH),
    # GA for SYSTEM / GW for administrators does not make the device world-writable
    ("D:P(A;;GA;;;SY)(A;;GR;;;WD)", SEVERITY_MEDIUM),
    # SDDL_DEVOBJ_SYS_ALL_ADM_RWX_WORLD_R_RES_R
    ("D:P(A;;GA;;;SY)(A;;GRGWGX;;;BA)(A;;GR;;;WD)(A;;GR;;;RC)", SEVERITY_MEDIUM),
    # write rights other than GA/GW/FA, and a hex access mask, do
    ("D:P(A;;FW;;;WD)", SEVERITY_HIGH),
    ("D:P(A;;0x1F01FF;;;WD)", SEVERITY_HIGH),
])
def test_world_accessible_severity_follows_the_low_privileged_aces(sddl, severity):
    exposure = DeviceExposure(level="world", sddl=(sddl,), world_sddl=(sddl,))
    (finding,) = assess_risk([], {}, exposure=exposure).by_category("world_accessible_device")
    assert finding.severity == severity


def test_reachable_imports_runtime_routines_intrinsics_and_unchecked_method():
    facts = tracked(referenced_names=frozenset({"MmMapIoSpace", "ZwTerminateProcess"}),
                    intrinsics=frozenset({"__wrmsr", "__in_al_dx", "__cpuid"}))
    handlers = {14: HandlerInfo(14, 0x1200, "DispatchDeviceControl", facts),
                15: HandlerInfo(15, 0x1300, "Internal", tracked(referenced_names=frozenset({"ZwOpenSection"})))}
    report = assess_risk([BUFFERED], handlers, imports=["MmMapIoSpace", "ZwOpenSection", "ZwTerminateProcess"],
                         runtime_routines=["MmCopyVirtualMemory", "MmMapIoSpace", "Unknown"], method_unchecked=True)
    titles = {f.title: f.severity for f in report.findings}
    assert titles["Calls MmMapIoSpace from IOCTL handler DispatchDeviceControl"] == SEVERITY_HIGH
    assert titles["Imports ZwOpenSection"] == SEVERITY_LOW            # only the internal handler references it
    assert titles["Resolves MmCopyVirtualMemory at run time"] == SEVERITY_MEDIUM
    assert "Resolves MmMapIoSpace at run time" not in titles           # already an import
    cpu = report.by_category("cpu_privileged")
    assert {f.severity for f in cpu} == {SEVERITY_HIGH, SEVERITY_LOW} and len(cpu) == 2
    assert report.by_category("method_not_validated")[0].severity == SEVERITY_MEDIUM


def test_probes_outside_try_and_validation():
    report = assess_risk([], {}, probes_outside_try=[(0x1400, "ProbeForRead"), (0x1400, "ProbeForRead")])
    (finding,) = report.by_category("probe_outside_try")
    assert finding.address == 0x1400 and finding.severity == SEVERITY_MEDIUM
    with pytest.raises(ParseError):
        assess_risk([], {14: HandlerInfo(14, 1, "x", None, "umdf")})
    multi = assess_risk([NEITHER], {14: [HandlerInfo(14, 1, "A", None), HandlerInfo(14, 2, "B", None, "fastio")]})
    assert len(multi.by_category("handler_not_analyzed")) == 2
    assert assess_risk([NEITHER], {14: [5, None]}).by_category("handler_not_analyzed")[0].address == 5


@pytest.mark.parametrize("name,kind", [
    ("__wrmsr", "msr_write"), ("__rdmsr", "msr_read"), ("__mov_cr_cr_gpr64", "control_register_write"),
    ("__writecr4", "control_register_write"), ("_WriteStatusReg", "msr_write"), ("__out_dx_al", "port_write"),
    ("__outbyte", "port_write"), ("__in_al_dx", "port_read"), ("__inbyte", "port_read"), ("__invlpg", "tlb_cache"),
    ("__wbinvd", "tlb_cache"), ("__lidt", "descriptor_table"), ("__cpuid", None), ("__mov_cr_gpr64_cr", None),
    (None, None),
])
def test_classify_intrinsic(name, kind):
    assert classify_intrinsic(name) == kind


def test_level_labels():
    assert level_label("info") == "NONE (informational findings only)"
    assert level_label(LEVEL_NOT_ASSESSED).startswith("NOT ASSESSED")
    assert level_label("high") == "HIGH"


def test_kmdf_unsafe_buffer_on_an_unprobed_path_and_wording_without_neither_codes():
    facts = tracked(referenced_names=frozenset({"WdfRequestRetrieveUnsafeUserInputBuffer",
                                                "WdfRequestProbeAndLockUserBufferForRead"}),
                    unprobed_sources=frozenset({"unsafe_input"}))
    report = assess_risk([NEITHER], {14: HandlerInfo(14, 0x2000, "EvtIoInCallerContext", facts, "kmdf")})
    assert report.by_category("probe_not_on_path")[0].severity == SEVERITY_HIGH
    raw = tracked(reads_type3_input_buffer=True, unprobed_sources=frozenset({"type3"}))
    finding = assess_risk([BUFFERED], {14: HandlerInfo(14, 1, "D", raw)}).by_category("unvalidated_user_buffer")[0]
    assert finding.title == "Raw user pointer read without a probe in D" and "whatever the transfer method" in finding.detail
