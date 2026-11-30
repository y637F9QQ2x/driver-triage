# Driver Triage

A Binary Ninja helper plugin for a first pass over Windows kernel drivers (WDM and
KMDF). It recovers dispatch routines, fast I/O and KMDF callbacks, resolves calls
through the KMDF function table, recovers IOCTL codes together with the code that
handles each of them, checks how the device is exposed and lists IOCTL attack-surface
patterns that deserve a closer manual look.

Everything the plugin reports is a heuristic starting point for review, not a
vulnerability verdict.

## Quick start

1. Open a driver (`.sys`) and run **Plugins > Driver Triage > Analyze Driver**. The
   analysis waits for Binary Ninja's own analysis to finish, runs in the background
   (progress and **Cancel** are in the status bar) and opens the report.
2. Browse the results in the report window, in the **Tags** sidebar (tag types
   *Driver Triage* and *Driver Triage Risk*) and in the renamed, typed and commented
   functions.
3. **Show Last Report** and **Export Report...** become available once a report has been
   stored in the database. **Remove Annotations...** undoes what the plugin added.
4. Right-click an instruction and choose **Plugins > Driver Triage > Decode IOCTL
   Constants Here** to decode the constants of that instruction.

## Commands

All commands live under **Plugins > Driver Triage** (the two "Here" commands are also in
the right-click menu of an instruction).

| Command | Enabled | What it does |
|---|---|---|
| Analyze Driver | a view is open and no analysis of it is running | Runs the analysis below, applies annotations (see Settings), stores the report in the database metadata (`driver_triage.report`) and opens it (or shows a short summary when *Show report* is off). Failures and cancellation are reported in a message box as well as in the log. |
| Show Last Report | a report is stored | Re-opens the stored report. |
| Export Report... | a report is stored | Saves the stored report as Markdown (`.md`), JSON (`.json`, the same format as the stored metadata) or plain text (`.txt`); a name without one of these extensions gets `.md`. |
| Remove Annotations... | a view is open and no analysis is running | After confirmation, removes every comment line the plugin added (including those of *Comment IOCTL Constants Here*), every highlight, tag and enum display, and restores the default `sub_*` names of functions it renamed (unless you renamed them since). Kept: applied prototypes, the `DRIVER_TRIAGE_IOCTL` enum type, the `WDFFUNCTIONS` type and the pointer type applied to the table variable, and the `WdfFunctions_01xxx` symbol (your own annotations may use them; delete them in the Types view or rename the symbol if you want them gone). One undo step. |
| Decode IOCTL Code... | a view is open | Decodes a value typed as `0x222003`, `222003h`, decimal `2236419` or `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)`. |
| Decode IOCTL Constants Here | always (instruction context) | Decodes the IOCTL-looking constants of the selected instruction, including values Binary Ninja's IL computed over several instructions (ARM64 `movz`/`movk`), with the confidence that each one is an IOCTL code and its SDK name when it is a documented code (shown as a possible name for shared/vendor ranges, see below). |
| Comment IOCTL Constants Here | always (instruction context) | Same, adds the decoding as a comment and confirms what was added. These comments are recorded in the annotation log: a re-run of the analysis never removes them, **Remove Annotations...** does. |

## What the analysis does

**IOCTL decoding.** Splits a code into device type, function, method and access exactly
like the `CTL_CODE` macro, with device-type names from the Windows SDK `devioctl.h` and
names for about 1,400 documented SDK/WDK IOCTL and FSCTL codes (`IOCTL_DISK_*`,
`IOCTL_STORAGE_*`, `FSCTL_*`, `IOCTL_HID_*`, `IOCTL_SCSI_*`, ...). A name counts as a
documented Microsoft code only when the device type is below `0x8000` and not
`FILE_DEVICE_UNKNOWN` (`0x22`) and the function number is below `0x800`. Vendor drivers
use the other ranges for their own codes (a vendor `0x0022000C` is not
`IOCTL_LAMP_SET_MODE`), so there the SDK name is shown only as a *possible SDK name
(shared/vendor range)*: it does not lower any severity and is not used for the
`DRIVER_TRIAGE_IOCTL` enum member, which is then `IOCTL_<code>`.

**WDM dispatch table.** Starting at the entry function and functions named
`DriverEntry`, `GsDriverEntry`, `FxDriverEntry` or `FxDriverEntryWorker`, the MLIL is
scanned for constant stores through the `DRIVER_OBJECT` parameter, its copies and
pointers derived from it (`p = DriverObject + 0x70`): `MajorFunction[0..27]`,
`DriverUnload`, `DriverStartIo`, `FastIoDispatch` and `DriverExtension->AddDevice`.
A loop that fills every slot (`MajorFunction[i] = X`, an induction pointer advanced by
the pointer size, or `rep stos`) sets all 28 slots; explicit stores that follow override
single slots. Functions that receive the `DRIVER_OBJECT` are followed up to the call
depth. Overwritten assignments are listed in the report (possible re-registration).
AMD64/ARM64 and x86 layouts are supported.

**Fast I/O.** `FAST_IO_DISPATCH.FastIoDeviceControl` is resolved from constant stores
into a global, pool or stack table, from the static table in the image, or from the
functions that write that member. It is analysed as an IOCTL handler whose buffers are
always raw user pointers.

**KMDF.** The `WDF_BIND_INFO` structure is located through its pointer to the
`L"KmdfLibrary"` component string (legacy and KMDF 1.25+ layouts). From it the plugin
- names the `WdfFunctions_01xxx` table pointer and resolves `WdfFunctions[i](...)` calls
  (also through a register copy and the Control Flow Guard dispatch pointer),
- recovers callbacks passed to `WdfDriverCreate`, `WdfIoQueueCreate`,
  `WdfDeviceInitSetFileObjectConfig`, `WdfDeviceInitSetIoInCallerContextCallback` and
  `WdfDeviceInitAssignWdmIrpPreprocessCallback`, from config structures built on the
  stack (cleared by `memset`/`RtlZeroMemory`) or passed as static structures,
- notes `WdfDeviceConfigureRequestDispatching` for device-control requests,
- optionally defines a `WDFFUNCTIONS` structure (typed `PFN_WDF*` members when the type
  libraries provide them) and applies a pointer to it on the table variable.

**Control-code handlers.** `IRP_MJ_DEVICE_CONTROL`, `IRP_MJ_INTERNAL_DEVICE_CONTROL` and
`IRP_MJ_FILE_SYSTEM_CONTROL` dispatch routines, `FastIoDeviceControl`, KMDF
`EvtIoDeviceControl`/`EvtIoInternalDeviceControl`, `EvtIoInCallerContext` (where
`WdfRequestRetrieveUnsafeUser*Buffer` and probing must happen), `EvtIoDefault` (when no
`EvtIoDeviceControl` exists or device-control requests are routed to it) and WDM IRP
preprocess callbacks for those majors. Each handler and its direct callees (up to the
call depth) are analysed together; a callee receives what it is passed
(`HandleIoctl(Irp, IoStack)`, `Worker(Type3InputBuffer)`), and the IRP returned by
`WdfRequestWdmGetIrp` and the fields filled by `WdfRequestGetParameters` are tracked
too. A routine that serves several majors is analysed once. Every routine is listed and
tagged on its own (`EvtIoDeviceControl`, `EvtIoInCallerContext` and `EvtIoDefault` are three
rows), and a finding names and points at the routine whose code shows the problem;
mitigating evidence (probes, length comparisons, MDL NULL checks) found in any routine of
the same major and framework counts for all of them, because, for example, a probe in
`EvtIoInCallerContext` protects the buffer the queue callback later uses.

**IOCTL / FSCTL extraction.** The value of `IoControlCode` (from the stack location,
KMDF's `IoControlCode` parameter, `WDF_REQUEST_PARAMETERS` or fast I/O) is followed
through copies, extensions, subtraction chains (`a = code - 0x2D4400; if (a == 4)`),
shifts and masks. Codes compared with it, `switch` case values and switch bases are
reported with high confidence and are never filtered. When no such data flow is found in
a handler, the plugin falls back to IOCTL-shaped constants in the handler code (the
report says which mode was used); the strict filter (default) then keeps codes with a
known SDK or vendor device type and drops zero/`0xFFFF` device types, NTSTATUS- and
`HRESULT_FROM_WIN32`-shaped values, values whose low 16 bits are zero and function code 0
on Microsoft device types. A documented SDK code with such a shape (`IOCTL_BEEP_SET` is
`0x00010000`, `IOCTL_DISK_GET_DRIVE_GEOMETRY` is `0x00070000`) is kept only with
corroboration, that is when `IoControlCode` is compared against it or it comes from a
dispatch table such a comparison reads; an unrelated `x == 0x10000` is dropped, and in
non-strict mode it stays at low confidence. Relational
comparisons (`code > 0x222010`, binary-search pivots) are kept only for codes also seen in
an equality comparison or a case. Dispatch on the function number only
(`((code >> 2) & 0xFFF) == n`) is rebuilt with the device type the driver checks.
Dispatch through a `{code, handler}` table compared in a loop is read from the binary;
if nothing else is found, read-only data is scanned for such tables.

For every code the report shows the major it is reachable from, how it was seen, the
function it was found in, the branch that handles it and that branch's handling callee
(renamed `Ioctl_<code>` when it handles exactly one code), and the constants the branch
compares `InputBufferLength`/`OutputBufferLength` with. The handling callee is the first
direct call in the branch that receives request data (the IRP, the stack location, a
buffer, a length or the code); without one it is the first direct call that is neither a
statically linked CRT/Rtl routine (`memset`, `memcpy`, `RtlCopyMemory`, ...), a tracing or
logging helper (`WPP_SF_*`, `WppAutoLogTrace`, `DbgPrintEx`, `McTemplateK0*`, ETW and
TraceLogging writers) or compiler support code, nor an unnamed `f(&local, 0, n)` (a
`memset` without a symbol). A branch that only calls such helpers has no handling callee.

**Device exposure.** In the entry and AddDevice/`EvtDriverDeviceAdd` call graphs the
plugin resolves `IoCreateDevice`, `IoCreateDeviceSecure`/`WdmlibIoCreateDeviceSecure`,
`IoCreateSymbolicLink`, `IoRegisterDeviceInterface` and the KMDF equivalents
(`WdfDeviceInitAssignName`, `WdfDeviceInitAssignSDDLString`,
`WdfControlDeviceInitAllocate`, `WdfDeviceCreateSymbolicLink`, characteristics and
exclusivity), including their `UNICODE_STRING` arguments (from `RtlInitUnicodeString`,
stack strings or static `UNICODE_STRING`s). The report lists the device names, links and
the path to open from user mode (`\\.\Name`), and rates the SDDL strings.

**Risk findings** (each with the address it refers to):
- `METHOD_NEITHER` IOCTLs reachable from user mode (documented Microsoft codes one level
  lower; a code with only a possible SDK name keeps the vendor severity); codes seen only
  under `IRP_MJ_INTERNAL_DEVICE_CONTROL` are informational (user mode cannot send them)
  and findings of internal handlers are capped at low.
- `FILE_ANY_ACCESS` IOCTLs, escalated when the device is reachable by non-administrators
  and informational when its SDDL restricts it to privileged principals (documented
  Microsoft codes are always informational; shared/vendor-range codes are not).
- Raw user pointers (`Type3InputBuffer`, `Irp->UserBuffer`, fast I/O buffers, KMDF unsafe
  buffers) read on a call path with no `ProbeForRead`/`ProbeForWrite`/`MmUserProbeAddress`
  check or inline user-address comparison: critical when no probe exists anywhere, high
  when probes exist only in unrelated code paths. A probe whose argument is not the buffer
  that is read, `MmIsAddressValid` used as validation, and (x64) probes outside any
  `__try/__except` range of their function are reported as well (for functions split into
  chained fragments, the scope table of the primary entry is used and covers every
  fragment).
- KMDF: unsafe buffer retrieval without probing, raw IRP access, request buffers
  retrieved with `MinimumRequiredSize` 0.
- Buffered/direct I/O: `SystemBuffer` used without any length comparison (per IOCTL
  branch where the branch is known), copy routines whose size is a request length,
  `IoStatus.Information` set from a request length, `Irp->MdlAddress` used without a NULL
  check, dispatch on the function number without checking the method bits.
- Dangerous kernel routines and privileged instructions (`wrmsr`, `rdmsr`, control-register
  writes, port I/O, descriptor-table loads, TLB/cache flushes): at their listed severity when
  referenced in a user-reachable IOCTL handler's call graph, one level lower when the routine
  is merely imported or the instruction occurs anywhere else in the image (every function's
  MLIL is scanned for these intrinsics, so instructions in `DriverEntry`, internal-only
  handlers or helpers beyond the call depth are found; the scan is bounded to 50,000
  functions and 5,000,000 IL instructions and the report notes when it stops early);
  routine names resolved through `MmGetSystemRoutineAddress` are checked too.
- Device exposure: named devices without an explicit security descriptor, SDDL strings
  that admit Everyone/Users/Authenticated Users, devices created without
  `FILE_DEVICE_SECURE_OPEN`.

**Risk level and score.** The level is the severity of the worst finding; a report with
only informational findings has no risk level ("NONE (informational findings only)").
When nothing driver-specific was recovered (no dispatch routine, no IOCTL code, no KMDF
binding) the level is **NOT ASSESSED** and the report says so first, because an empty
result is not a clean bill of health. The score (0-100) adds, per finding category, the
weight of its worst finding (critical 40, high 20, medium 8, low 3, info 0) plus 2 for
each further finding of that category (at most 5 extra), capped at 100. The driver model
is reported as WDM only with evidence (a recovered dispatch store, kernel-only imports
or the PE subsystem `NATIVE`); otherwise it is "unknown (not recognised as a kernel
driver)".

**Annotations** (each can be switched off; all changes of one run are one undo step):
- **Renaming:** only default-named (`sub_*`) functions are renamed (`DispatchDeviceControl`,
  `DispatchDefault` for a routine installed by a fill loop, `FastIoDeviceControl`,
  `EvtIoDeviceControl`, `Ioctl_00222003`, ...). Names you set and names from PDBs or
  exports are kept; for the latter the role is added as a function comment.
- **Prototypes:** recovered routines get their WDK prototype (`DRIVER_DISPATCH`,
  `FAST_IO_DEVICE_CONTROL`, `EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL`, ...) when their type is
  still the auto-generated one; WDK type names the view does not know (no type library)
  are replaced by plain types.
- **Comments, highlights, tags, enum display:** comments at dispatch assignments, IOCTL
  compare sites and KMDF calls (existing comments are extended, never replaced), red
  highlights at `METHOD_NEITHER` compare sites, tags at handlers, IOCTL sites and risk
  findings, and the enum `DRIVER_TRIAGE_IOCTL` applied to the code constants at their
  compare sites.
- **Re-running:** a log of what was added is kept in the database
  (`driver_triage.annotations`). Re-running adds nothing twice and, by default, removes
  comments, highlights, tags and enum displays of the previous run that no longer apply.
  Renames and prototypes are kept; **Remove Annotations...** also restores the renamed
  functions' default names and removes the role comments and the comments of *Comment
  IOCTL Constants Here* (applied prototypes, the `DRIVER_TRIAGE_IOCTL` and `WDFFUNCTIONS`
  types and the `WdfFunctions_01xxx` symbol stay; use Undo right after a run to revert
  those too).
- When a handler address has no function, one is created there (and Binary Ninja's
  skipped analysis of a handler is re-enabled); the report lists these changes under
  *Applied changes* together with the renames and counts, and its *Options* line shows the
  settings that produced it.

## Settings

| Key | Default | Meaning |
|---|---|---|
| `driverTriage.maxCallDepth` | 2 | Callee levels followed from entry points and handlers (0-6). |
| `driverTriage.maxFunctions` | 400 | Upper bound on functions analysed in each phase (dispatch recovery, KMDF call resolution, each handler's call graph); a note is added when it is reached. |
| `driverTriage.maxIlNodes` | 200000 | IL nodes converted per function; larger functions are truncated and the report says so. |
| `driverTriage.strictIoctlFilter` | true | Use the strict filter for heuristic (non-data-flow) IOCTL candidates. |
| `driverTriage.createMissingFunctions` | true | Create functions at handler addresses that have none and re-enable skipped handler analysis. |
| `driverTriage.waitForAnalysis` | true | Wait for Binary Ninja's auto-analysis before analysing. |
| `driverTriage.renameHandlers` | true | Rename default-named (`sub_*`) handlers and callbacks. |
| `driverTriage.applyPrototypes` | true | Apply WDK prototypes to recovered routines. |
| `driverTriage.annotate` | true | Add comments, name `WdfFunctions_01xxx`. |
| `driverTriage.highlight` | true | Highlight `METHOD_NEITHER` compare sites. |
| `driverTriage.addTags` | true | Tag handlers, IOCTL sites and risk findings. |
| `driverTriage.applyIoctlEnum` | true | Display recovered codes with the `DRIVER_TRIAGE_IOCTL` enum. |
| `driverTriage.defineWdfTypes` | true | Define and apply the `WDFFUNCTIONS` type (independent of `annotate`). |
| `driverTriage.removeStaleAnnotations` | true | On re-run, remove annotations of the previous run that no longer apply. |
| `driverTriage.showReport` | true | Open the report when the analysis finishes (otherwise show a summary). |

## Headless batch triage

With a Binary Ninja licence that allows headless use and its Python API on `sys.path`:

```
python -m driver_triage driver.sys more.sys            # text reports on standard output
python -m driver_triage --format json --output out/ C:/drivers/*.sys
python -m driver_triage --fail-on high vendor.sys      # exit code 3 when the level is high or worse
python -m driver_triage --bndb driver.sys              # also apply annotations, save driver.sys.bndb
```

Run it from the folder that contains the `driver_triage` package. Without `--bndb`
nothing is written; the input files are never modified. `--format json` with several
inputs and no `--output` prints one JSON array with a report per analysed file (a single
input prints the report object). `--call-depth`, `--max-functions`, `--max-il-nodes` and
`--no-strict` correspond to `driverTriage.maxCallDepth`, `maxFunctions`, `maxIlNodes` and
`strictIoctlFilter` (off).

## Limitations

- Tracking is flow-insensitive (a value is forgotten when its variable is reassigned)
  and follows values only through parameters of direct calls; a control code or IRP that
  is passed through a structure or a global is lost, and those callees fall back to
  heuristic extraction only when no data flow was found in the handler at all.
- Probe checks are per call path but not per instruction order, and a probe is matched
  to the buffer only when the same value is passed to it. The `__try` check reads the x64
  `__C_specific_handler` scope tables of the function that calls the probe (following
  chained unwind entries to the primary function); a `__try` in a caller is not
  considered.
- IOCTL codes computed at run time are not resolved. Data-table dispatch is recovered
  when the table is compared in the handler (indexed or induction-pointer loops); the
  data scan for tables runs only when nothing else was found and can be wrong.
- Device exposure covers the calls listed above; security set through INF files or the
  registry, `IoSetDeviceInterfacePropertyData` and similar is not evaluated, and the
  default security of a named device is assumed to admit ordinary users.
- File-system minifilters (communication ports), NDIS and Storport miniports register
  their I/O entry points with class libraries that are not analysed; the report notes it.
- KMDF support requires the standard WDK `WdfDriverEntry` stub (`KmdfLibrary` bind
  info). UMDF drivers are not handled. Function-table names are known for indexes 0-457
  (KMDF 1.35).
- The unit tests run the adapter against a stub of the Binary Ninja Python API that
  mirrors the real names, signatures and IL operand names; fixtures reproduce MLIL/HLIL
  shapes taken from Binary Ninja's output for real drivers. `integration/` holds an
  opt-in test that runs the analysis on real drivers with the real API (see below); the
  plugin has not been validated against a large corpus of drivers.

## Data sources

- KMDF function table and per-version `WdfFunctionTableNumEntries`: generated by
  `tools/gen_tables.py` from the WDK `wdf/kmdf/<version>/wdffuncenum.h` headers.
- Device types: Windows SDK 10.0.28000 `shared/devioctl.h`.
- Documented IOCTL/FSCTL names (`core/ioctl_names.py`): generated by `tools/gen_tables.py`,
  which expands every `IOCTL_*`/`FSCTL_*`/`SMART_*` macro of the Windows Kits `shared`,
  `um` and `km` headers through `CTL_CODE`.
- `DRIVER_OBJECT`, `IRP`, `IO_STACK_LOCATION`, `FAST_IO_DISPATCH`, `WDF_REQUEST_PARAMETERS`,
  `WDF_*_CONFIG` offsets and the `WDF_BIND_INFO` layouts were checked against
  MSVC-compiled WDK headers and the `WdfDriverEntry.lib` stubs; the tests contain those
  known-answer values.

## Development

```
python -m pytest tests/
python -m coverage run --source=driver_triage/core --branch -m pytest tests/ && python -m coverage report
python tools/gen_tables.py --kits "C:/Program Files (x86)/Windows Kits/10/Include" --check
```

The opt-in integration test needs `DRIVER_TRIAGE_BN_PYTHON` (Binary Ninja's `python`
folder) and `DRIVER_TRIAGE_SAMPLES` (a JSON manifest of drivers and expected results, see
the docstring of `integration/test_real_binaryninja.py`): `python -m pytest integration`.

`driver_triage/core` is pure Python (standard library only) and has no Binary Ninja
dependency; `bn_adapter.py` converts Binary Ninja IL into the core's small IL model and
applies results back. No network access, no telemetry, nothing is executed from analysed
data. Python 3.10 or newer.

## License

MIT. Copyright (c) 2026 Kazuma Matsumoto. See `LICENSE`.
