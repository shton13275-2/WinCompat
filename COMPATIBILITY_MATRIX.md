# WinCompat EXE Compatibility Matrix

This document tracks what the current smoke tests actually verify. A passing
host-side smoke test is not, by itself, proof that the same executable works
on an iOS device.

| Test | Coverage | Verification boundary |
| --- | --- | --- |
| `GuiSmokeTest` | x64 GUI window creation, message dispatch, GDI text/rectangle drawing, pointer and keyboard input, close handling | Host-side workflow plus user-confirmed execution on iOS |
| `X64CoreSmokeTest` | x64 integer arithmetic, loops, conditional branches, CALL/RET and stack behavior | Host-side smoke runner |
| `X64DllSmokeTest` | EXE-to-DLL calls and a two-level DLL dependency chain | Host-side smoke runner |
| `X64FileApiSmokeTest` | Virtual file create/write/seek/read/compare/close/delete | Host-side smoke runner |

## Current milestone

The GUI smoke executable is already confirmed by the user to run in WinCompat
on iOS. The current iOS build also packages successfully in GitHub Actions.

The other rows represent automated host-side coverage. They should not be
described as iOS-device-confirmed until each corresponding EXE is run on the
device.

## Next compatibility milestone

Move from isolated smoke fixtures toward representative general-purpose
Windows applications. For each candidate, record:

1. PE architecture and subsystem.
2. Imported DLLs and functions.
3. Whether all imports resolve.
4. Whether execution reaches the main UI or completes its intended task.
5. Any unsupported CPU instruction, API, or runtime dependency.
6. Whether the same result is reproducible on an iOS device.

Only implement a missing API or instruction when a real test executable
demonstrates that it is a blocker. Avoid adding APIs solely to increase the
implementation count.
