# Changelog

## 0.2.0 (report schema 2)

### Fixed
- The exports end the rundll32 process with the run's exit code; previously rundll32 always exited with 0.
- `-o -` no longer reaches `_setmode()` with an invalid descriptor (which ended the process) when stdout has no handle.
- Service enumeration no longer fails with `ERROR_MORE_DATA` when the service list is larger than the first buffer.
- The `write-report` action is recorded as `attempted` instead of claiming `ok` before the write.
- The rtcore drop folder is no longer described as the service's binary path.
- `--apply` refuses to run when the temp directory is unknown, instead of using a path at the root of the current drive.

### Changed
- Only file-not-found and path-not-found count as the designed start refusal; any other refusal is `START_REFUSED_OTHER`, exit code 6.
- After an unexpected start, a `SERVICE_CONTROL_STOP` is sent before the delete.
- `--apply` refuses when a service with the planned name already exists (`SERVICE_NAME_IN_USE`).
- Help, version and command-line errors go to `palletjack-message.txt`, never to the report.
- The report falls back to `%TEMP%` when the DLL's folder is not writable; `options.out` is now the list of paths tried.
- Wide exports (`StageW` and so on) and UTF-8 file paths through `_wfopen`.
- New catalog field `drop_dir`; new self-checks for the drop fields and the apply classification.

## 0.1.0
- First version.
