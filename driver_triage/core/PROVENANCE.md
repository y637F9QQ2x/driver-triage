# Provenance of the bundled data

The core has no `data/` directory: its two name tables are generated Python
modules next to this file. They are built only from open-source projects that
Microsoft publishes under the MIT license, by `tools/gen_tables.py` (a
development tool that is never imported or run by the plugin). Nothing in them
comes from locally installed Windows SDK or WDK files, from compiled libraries
or from analysed drivers.

## `wdf_functions.py`: KMDF function-table names and counts

- Origin: the public KMDF headers
  `src/publicinc/wdf/kmdf/<version>/wdffuncenum.h` (versions 1.15, 1.17, 1.19,
  1.21, 1.23, 1.25, 1.27, 1.31 and 1.33) of
  [Windows-Driver-Frameworks](https://github.com/microsoft/Windows-Driver-Frameworks),
  commit `b6191d9543441329154da32f7ab9bdd97228dd3c`. The tables hold the
  `<Name>TableIndex` order (458 names) and `WdfFunctionTableNumEntries` of each
  version; every version's table is a prefix of the newest one.
- License: MIT, `Copyright (c) 2015 Microsoft`. The full notice is reproduced
  below and in the docstring of `wdf_functions.py`.

## `ioctl_names.py`: device types and control-code names

- Origin: the `pub const` items of the
  [windows-sys](https://crates.io/crates/windows-sys) crate 0.61.2 (crate file
  SHA-256 `ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc`),
  which Microsoft generates from its Win32 and WDK API metadata
  ([windows-rs](https://github.com/microsoft/windows-rs)). Taken from it: the
  `FILE_DEVICE_*` device types (89), the `IOCTL_*_BASE`/`*CONTROLTYPE` spellings
  of device types (7) and every `IOCTL_*`, `FSCTL_*`, `SMART_*` and
  `OBSOLETE_IOCTL_*` constant whose device type is neither 0 nor `0xFFFF` (863
  names of 849 codes).
- License: the crate is offered under MIT OR Apache-2.0; it is used here under
  the MIT license, `Copyright (c) Microsoft Corporation.` The full notice is
  reproduced below and in the docstring of `ioctl_names.py`.

## Regenerating

```
python tools/gen_tables.py --wdf <Windows-Driver-Frameworks checkout> --windows-sys <unpacked windows-sys-0.61.2> --write
python tools/gen_tables.py --wdf <Windows-Driver-Frameworks checkout> --windows-sys <unpacked windows-sys-0.61.2> --check
```

`--check` reports whether the checked-in modules equal the generated ones.

## Everything else

The other built-in tables are written by hand from Microsoft's public driver
documentation: the `CTL_CODE` layout, the `IRP_MJ_*` codes, the structure
offsets of `DRIVER_OBJECT`, `IRP`, `IO_STACK_LOCATION`, `FAST_IO_DISPATCH`,
`WDF_REQUEST_PARAMETERS`, `WDF_BIND_INFO` and the KMDF config structures, the
routine prototypes, and the names of kernel routines and SDDL principals. They
contain API names and numbers only, no third-party code.

The test fixtures are synthetic: IL trees, views and structures are written in
the tests or built by them, and no bytes or decompiled output of any third-party
binary or library are included.

## Notices

Windows-Driver-Frameworks (`wdf_functions.py`):

```
The MIT License (MIT)

Copyright (c) 2015 Microsoft

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

windows-sys (`ioctl_names.py`):

```
MIT License

Copyright (c) Microsoft Corporation.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE
```
