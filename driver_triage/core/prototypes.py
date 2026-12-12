"""Function prototypes for recovered driver routines (WDM, KMDF and fast I/O).

Each role maps to a return type and parameters written with the WDK type names
(``PDEVICE_OBJECT``, ``PIRP``, ``WDFREQUEST`` ...).  :func:`prototype_text`
renders a C declaration, substituting a plain fallback type for every WDK name
the caller reports as unavailable, so the declaration always parses even
without the Windows kernel type libraries.
"""

from __future__ import annotations

from typing import Callable, Mapping, Optional, Tuple

from .errors import ParseError

__all__ = ["PROTOTYPES", "TYPE_FALLBACKS", "role_for_name", "prototype_text", "required_types",
           "ROLE_DISPATCH", "ROLE_FAST_IO_DEVICE_CONTROL"]

ROLE_DISPATCH = "DRIVER_DISPATCH"
ROLE_FAST_IO_DEVICE_CONTROL = "FAST_IO_DEVICE_CONTROL"

Param = Tuple[str, str]  # (type, name)

#: role -> (return type, parameters, ``__stdcall`` on x86).  x86 kernel-mode WDK builds use /Gz,
#: so DRIVER_DISPATCH and the KMDF EVT_* callbacks alike are __stdcall there.
PROTOTYPES: Mapping[str, Tuple[str, Tuple[Param, ...], bool]] = {
    "DRIVER_INITIALIZE": ("NTSTATUS", (("PDRIVER_OBJECT", "DriverObject"), ("PUNICODE_STRING", "RegistryPath")), True),
    ROLE_DISPATCH: ("NTSTATUS", (("PDEVICE_OBJECT", "DeviceObject"), ("PIRP", "Irp")), True),
    "DRIVER_UNLOAD": ("void", (("PDRIVER_OBJECT", "DriverObject"),), True),
    "DRIVER_ADD_DEVICE": ("NTSTATUS", (("PDRIVER_OBJECT", "DriverObject"),
                                       ("PDEVICE_OBJECT", "PhysicalDeviceObject")), True),
    "DRIVER_STARTIO": ("void", (("PDEVICE_OBJECT", "DeviceObject"), ("PIRP", "Irp")), True),
    ROLE_FAST_IO_DEVICE_CONTROL: ("BOOLEAN", (
        ("PFILE_OBJECT", "FileObject"), ("BOOLEAN", "Wait"), ("PVOID", "InputBuffer"), ("ULONG", "InputBufferLength"),
        ("PVOID", "OutputBuffer"), ("ULONG", "OutputBufferLength"), ("ULONG", "IoControlCode"),
        ("PIO_STATUS_BLOCK", "IoStatus"), ("PDEVICE_OBJECT", "DeviceObject")), True),
    "EVT_WDF_DRIVER_DEVICE_ADD": ("NTSTATUS", (("WDFDRIVER", "Driver"), ("PWDFDEVICE_INIT", "DeviceInit")), True),
    "EVT_WDF_DRIVER_UNLOAD": ("void", (("WDFDRIVER", "Driver"),), True),
    "EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL": ("void", (
        ("WDFQUEUE", "Queue"), ("WDFREQUEST", "Request"), ("size_t", "OutputBufferLength"),
        ("size_t", "InputBufferLength"), ("ULONG", "IoControlCode")), True),
    "EVT_WDF_IO_QUEUE_IO_READ": ("void", (("WDFQUEUE", "Queue"), ("WDFREQUEST", "Request"),
                                          ("size_t", "Length")), True),
    "EVT_WDF_IO_QUEUE_IO_DEFAULT": ("void", (("WDFQUEUE", "Queue"), ("WDFREQUEST", "Request")), True),
    "EVT_WDF_IO_QUEUE_IO_STOP": ("void", (("WDFQUEUE", "Queue"), ("WDFREQUEST", "Request"),
                                          ("ULONG", "ActionFlags")), True),
    "EVT_WDF_IO_QUEUE_IO_RESUME": ("void", (("WDFQUEUE", "Queue"), ("WDFREQUEST", "Request")), True),
    "EVT_WDF_IO_IN_CALLER_CONTEXT": ("void", (("WDFDEVICE", "Device"), ("WDFREQUEST", "Request")), True),
    "EVT_WDFDEVICE_WDM_IRP_PREPROCESS": ("NTSTATUS", (("WDFDEVICE", "Device"), ("PIRP", "Irp")), True),
    "EVT_WDF_DEVICE_FILE_CREATE": ("void", (("WDFDEVICE", "Device"), ("WDFREQUEST", "Request"),
                                            ("WDFFILEOBJECT", "FileObject")), True),
    "EVT_WDF_FILE_CLOSE": ("void", (("WDFFILEOBJECT", "FileObject"),), True),
}

#: WDK type name -> stand-in used when the view does not know the type.
TYPE_FALLBACKS: Mapping[str, str] = {
    "NTSTATUS": "int32_t", "BOOLEAN": "uint8_t", "ULONG": "uint32_t", "PVOID": "void*", "size_t": "uint64_t",
    "PDRIVER_OBJECT": "void*", "PDEVICE_OBJECT": "void*", "PIRP": "void*", "PUNICODE_STRING": "void*",
    "PFILE_OBJECT": "void*", "PIO_STATUS_BLOCK": "void*", "WDFDRIVER": "void*", "PWDFDEVICE_INIT": "void*",
    "WDFQUEUE": "void*", "WDFREQUEST": "void*", "WDFDEVICE": "void*", "WDFFILEOBJECT": "void*",
}

_CALLBACK_ROLES: Mapping[str, str] = {
    "DriverEntry": "DRIVER_INITIALIZE", "DriverUnload": "DRIVER_UNLOAD", "AddDevice": "DRIVER_ADD_DEVICE",
    "DriverStartIo": "DRIVER_STARTIO", "FastIoDeviceControl": ROLE_FAST_IO_DEVICE_CONTROL,
    "EvtDriverDeviceAdd": "EVT_WDF_DRIVER_DEVICE_ADD", "EvtDriverUnload": "EVT_WDF_DRIVER_UNLOAD",
    "EvtIoDeviceControl": "EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL",
    "EvtIoInternalDeviceControl": "EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL",
    "EvtIoRead": "EVT_WDF_IO_QUEUE_IO_READ", "EvtIoWrite": "EVT_WDF_IO_QUEUE_IO_READ",
    "EvtIoDefault": "EVT_WDF_IO_QUEUE_IO_DEFAULT", "EvtIoStop": "EVT_WDF_IO_QUEUE_IO_STOP",
    "EvtIoResume": "EVT_WDF_IO_QUEUE_IO_RESUME", "EvtIoCanceledOnQueue": "EVT_WDF_IO_QUEUE_IO_DEFAULT",
    "EvtIoInCallerContext": "EVT_WDF_IO_IN_CALLER_CONTEXT",
    "EvtDeviceWdmIrpPreprocess": "EVT_WDFDEVICE_WDM_IRP_PREPROCESS",
    "EvtDeviceFileCreate": "EVT_WDF_DEVICE_FILE_CREATE", "EvtFileClose": "EVT_WDF_FILE_CLOSE",
    "EvtFileCleanup": "EVT_WDF_FILE_CLOSE",
}


def role_for_name(name: str) -> Optional[str]:
    """Prototype role of a recovered routine name (``Dispatch*`` names are dispatch routines)."""
    if not isinstance(name, str):
        return None
    if name.startswith("Dispatch"):
        return ROLE_DISPATCH
    return _CALLBACK_ROLES.get(name)


def required_types(role: str) -> Tuple[str, ...]:
    if role not in PROTOTYPES:
        raise ParseError(f"unknown prototype role {str(role)[:64]!r}")
    returns, params, _ = PROTOTYPES[role]
    names = [returns] + [t for t, _ in params]
    return tuple(dict.fromkeys(n for n in names if n != "void"))


def prototype_text(role: str, function_name: str, *, available: Callable[[str], bool] = lambda _: True,
                   pointer_size: int = 8) -> str:
    """C declaration ``ret [__stdcall] name(params)`` for ``role``.

    ``available(type_name)`` tells whether the view knows a WDK type; unknown
    types are replaced by :data:`TYPE_FALLBACKS`.
    """
    if role not in PROTOTYPES:
        raise ParseError(f"unknown prototype role {str(role)[:64]!r}")
    if not isinstance(function_name, str) or not function_name.isidentifier():
        raise ParseError("function name must be a C identifier")
    returns, params, stdcall = PROTOTYPES[role]

    def resolve(type_name: str) -> str:
        if type_name == "void":
            return type_name
        try:
            known = bool(available(type_name))
        except Exception:
            known = False
        if known:
            return type_name
        if type_name == "size_t":  # pointer-sized: a 64-bit stand-in would shift later x86 stack parameters
            return "uint32_t" if pointer_size == 4 else "uint64_t"
        return TYPE_FALLBACKS.get(type_name, "void*")

    convention = " __stdcall" if stdcall and pointer_size == 4 else ""
    rendered = ", ".join(f"{resolve(t)} {n}" for t, n in params)
    return f"{resolve(returns)}{convention} {function_name}({rendered})"
