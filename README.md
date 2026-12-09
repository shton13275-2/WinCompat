# WinCompat

An experimental iOS-oriented Windows compatibility layer.

**Current status:** WinCompat can inspect PE32 (x86) and PE32+ (x64) executable metadata. It does not execute Windows programs.

## Goals

- Inspect PE32 (x86) and PE32+ (x64) executable files.
- Build a portable C++ core.
- Add a CPU interpreter and a carefully scoped Win32 compatibility layer over time.
- Provide an iOS interface using SwiftUI once the core is ready.

## Current milestone

The PE inspection layer identifies the executable architecture and reads structural metadata, including the image base, entry-point RVA, alignment and image sizes, standard data directories, and section headers. It checks that section data ranges fit inside the supplied file and rejects several malformed layouts.

This is metadata inspection only. It does not map sections into memory, resolve imported functions, or execute code.

## Build

Requires CMake 3.20+ and a C++20 compiler.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## GitHub Actions

The CI workflow builds and tests the portable C++ core on Ubuntu and macOS for pushes, pull requests, and manual runs.

An iOS build workflow will be added after an Xcode project and signing strategy exist. GitHub-hosted macOS runners can compile and test an iOS target, but installing it on a physical iPhone requires Apple signing/provisioning.

## Security

Treat all EXE/DLL files as untrusted input. The current parser reads and validates metadata; it is not a sandbox or execution environment. Do not add executable loading or execution until memory boundaries, API isolation, resource limits, and process isolation have been designed.

## License

TBD. Choose a license before accepting outside contributions.
