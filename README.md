# palletjack

A one-shot **BYOVD loader emulator** for detection engineering, delivered as a
rundll32 DLL. It walks the loader chain documented in real bring-your-own-vulnerable-driver
campaigns and writes a JSON report that cites a source for every value. The one
step it actually executes is optional (`--apply`) and inert: it creates a kernel-type
service whose binary file does not exist, asks the SCM to start it, and deletes it
again.

> **Scope:** authorized lab use on monitored Windows 10/11 virtual machines only.
> `Stage` and `Guard` refuse to run unless the VM check confirms a virtual machine,
> and no switch turns that check off.

## What it never does

- writes, drops or loads a driver file
- opens a driver device or sends an IOCTL
- opens, reads or terminates another process
- loops, schedules, persists or uses the network

What it **does** do with `--apply`: `CreateServiceW(SERVICE_KERNEL_DRIVER)` with a
binary path under `%TEMP%\palletjack\` that it has just checked does not exist,
then `StartServiceW` (expected to be refused with file or path not found), and
then `DeleteService`. If the start succeeds anyway, meaning a file was placed there
in between, it sends `SERVICE_CONTROL_STOP`, deletes the service and exits with code 5.

## Exports

```
rundll32 palletjack.dll,Stage [--driver <name>] [--apply] [-o <file>] [-p]
rundll32 palletjack.dll,Guard [-o <file>] [-p]
rundll32 palletjack.dll,Catalog [-o <file>] [-p]
rundll32 palletjack.dll,SelfCheck [-o <file>] [-p]
```

| Export      | What it does                                                         | VM check |
|-------------|----------------------------------------------------------------------|----------|
| `Stage`     | VM check, read-only SCM telemetry, the narrated loader chain, and with `--apply` the inert service steps | yes |
| `Guard`     | the VM check and its evidence only                                   | yes      |
| `Catalog`   | the built-in driver catalog (static data)                            | no       |
| `SelfCheck` | internal consistency checks (static logic)                           | no       |

Each export also exists as a wide variant (`StageW` and so on). rundll32 prefers the
wide one, so non-ASCII paths work.

### Options

| Option            | Meaning |
|-------------------|---------|
| `-o, --out <file>`| write the report (or message) to `<file>`. `-` means stdout, which under rundll32 only exists when it is redirected (`rundll32 … > r.json`) |
| `--driver <name>` | catalog entry to emulate (default: the first entry, `gdrv`) |
| `--apply`         | execute the inert service steps (`Stage` only; needs an elevated process) |
| `-p, --pretty`    | pretty-print the JSON |
| `-h`, `-V`        | help / version |

### Output files

- The report goes to `palletjack-report.json` next to the DLL, or to `%TEMP%` when
  the DLL's folder is not writable.
- Help, version and command-line errors go to `palletjack-message.txt`, so a
  mistyped option never overwrites the last report.
- `-o` replaces both locations and has no fallback.

### Exit codes

The export ends the rundll32 process with the run's exit code, so `%ERRORLEVEL%` /
`$LASTEXITCODE` carry it.

| Code | Meaning |
|------|---------|
| 0  | ok (with `--apply`: the start was refused as designed) |
| 1  | SCM telemetry or report write failed |
| 2  | not virtualized |
| 3  | virtualization unconfirmed (hypervisor present, no VM identity found) |
| 4  | an apply step failed (staging file exists, service name in use, no elevation, delete failed, …) |
| 5  | the service start unexpectedly succeeded |
| 6  | the start was refused, but not because the binary file is missing (e.g. code integrity, driver block list) |
| 64 | bad command line |

## Driver catalog

| Key        | File             | Vendor     | CVE            | Source |
|------------|------------------|------------|----------------|--------|
| `gdrv`     | `gdrv.sys`       | GIGABYTE   | CVE-2018-19320 | Sophos, RobbinHood (2020) |
| `dbutil`   | `dbutil_2_3.sys` | Dell       | CVE-2021-21551 | Dell DSA-2021-088 |
| `rtcore`   | `RTCore64.sys`   | Micro-Star | CVE-2019-16098 | Sophos, BlackByte (2022) |
| `aswArPot` | `aswArPot.sys`   | Avast      | CVE-2022-26523 | Trend Micro, AvosLocker (2022) |

Each field is either taken from the cited source or left empty. An empty field
means the source does not publish it, and the report says so. No hashes are
included; the [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) catalog is
the source for those. Run `Catalog` for the full list of sources.

## Telemetry `--apply` should produce

| Source | Event |
|--------|-------|
| System log | 7045 service installed (type: kernel driver), 7000 service failed to start |
| Security log | 4697 service installed (if auditing is enabled) |
| Sysmon | 13 registry value set (`…\Services\<name>\ImagePath`), 1 process create (`rundll32.exe` with a DLL from a user-writable folder) |
| Not produced, by design | Sysmon 6 driver loaded |

The derived service names (`palletjack-gdrv`, `palletjack-RTCore64`) and the display
name make test runs easy to tell apart from real activity. The `dbutil` and `aswArPot`
entries use the published service names (`DBUtil_2_3`, `aswSP_ArPot2`), so key rules
on behaviour (a kernel-type service whose image path is in a user-writable folder),
not on names.

## Report outline (schema 2)

```
schema, tool, version, generated, mode, dll
guard      { vm, hypervisor, hypervisor_bit, signals[] }
host       { name, product, release, build, arch, elevated }
options    { driver, apply, pretty, out[] }        # out: paths in the order tried
driver     { name, file, vendor, cve, service_name, service_name_source,
             drop_path, drop_dir, ioctl, abuse, source }
mirror[]   { step, name, api, detail, performed: "never", source }
actions[]  { step, name, api, result, detail }      # what palletjack itself did
telemetry  { services, drivers, running, catalog_service_present[], catalog_service_refused[] }
apply      { service, display_name, description, bin_path, steps[] }   # --apply only
result     { exit_code, code, message }
sources[]  { id, title, url }
```

## Building

| Toolchain | Command |
|-----------|---------|
| mingw-w64 (Linux) | `make windows` → `build/palletjack.dll` |
| MSVC (x64 Native Tools prompt) | `build.bat` → `build\palletjack.dll` |
| Native tests (Linux) | `make test` |

For a 32-bit build, add `-Wl,--kill-at` (mingw) or a `.def` file (MSVC); otherwise
the `CALLBACK` exports are decorated and rundll32 cannot find them.

## Layout

```
src/palletjack.cpp         the whole tool: portable core + Windows platform layer
tests/palletjack_test.cpp  native test build: real core, mocked platform functions
Makefile, build.bat        builds
.github/workflows/ci.yml   native tests + mingw cross-compile on every push
```

The portable core (JSON, catalog, command-line parsing, VM check decision, apply
classification, report writing) is exercised on Linux through ten mocked platform
functions. The Windows platform layer is compiled in CI but only runs on Windows.
