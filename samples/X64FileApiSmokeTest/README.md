# x64 File API Smoke Test

This sample validates the x64 guest import and file-API path without using the
C/C++ runtime. It creates a file in WinCompat's in-memory virtual filesystem,
writes a short payload, seeks to the beginning, reads it back, compares the
bytes, closes the handle, and deletes the file.

## Build with an x64 Visual Studio Developer Command Prompt

```bat
cl /nologo /c /Od /GS- /GR- /EHs-c- /Zl /W4 /WX X64FileApiSmokeTest.cpp
link /nologo /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:entry /NODEFAULTLIB /OUT:X64FileApiSmokeTest.exe X64FileApiSmokeTest.obj kernel32.lib
```

No CRT startup or CRT library is required. The executable imports these
functions from `kernel32.dll`:

- `CreateFileW`
- `WriteFile`
- `SetFilePointer`
- `ReadFile`
- `CloseHandle`
- `DeleteFileW`

## Expected result

A successful run returns **`0x57460001`** (decimal `1464207361`).

Failure codes identify the stage:

| Exit code | Meaning |
| --- | --- |
| `0x5746E001` | CreateFileW |
| `0x5746E002` | WriteFile |
| `0x5746E003` | SetFilePointer |
| `0x5746E004` | ReadFile |
| `0x5746E005` | Data comparison |
| `0x5746E006` | CloseHandle |
| `0x5746E007` | DeleteFileW |

The test uses only WinCompat's in-memory virtual filesystem; it does not access
the iOS host filesystem.
