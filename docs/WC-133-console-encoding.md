# WC-133: x64 console output and UTF-8 conversion

This milestone adds a small x64 console/text surface for command-line EXEs.

## Registered exports

The runtime registers these exports through both `kernel32.dll` and
`kernelbase.dll`:

- `GetStdHandle`
- `WriteConsoleA` and `WriteConsoleW`
- `MultiByteToWideChar` and `WideCharToMultiByte`

The x64 process runtime captures output through
`GuestProcessRuntime64::standardOutput()`. Hosts may clear the accumulated
text with `clearStandardOutput()`. The same host output sink is used by
`WriteFile` when the guest passes the standard-output or standard-error
pseudo-handle, allowing CRT output paths that eventually call `WriteFile`.

## Encoding contract

Code page 65001 (UTF-8) is supported. Code page 0 (`CP_ACP`) is deliberately
mapped to UTF-8 for the iOS host. Conversion validates UTF-8 and UTF-16
surrogate pairs, supports explicit lengths and the -1 null-terminated form,
and uses the Windows two-call size-query pattern. Strict invalid-character
flags are accepted. Other legacy code pages and best-fit/default-character
substitution are not implemented.

Console writes are bounded to 1 MiB per call, and the process runtime retains at most 4 MiB of captured output. `WriteConsoleA` expects UTF-8
bytes; `WriteConsoleW` accepts UTF-16 code units. Output is normalized to UTF-8
before it reaches the host sink. Standard input and interactive console input
are not implemented in this milestone.
