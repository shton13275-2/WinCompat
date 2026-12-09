# WinCompat

An experimental iOS-oriented Windows compatibility layer.

**Current status:** project scaffold only. This repository does not yet execute Windows programs.

## Goals

- Inspect PE32 (x86) and PE32+ (x64) executable files.
- Build a portable C++ core.
- Add a CPU interpreter and a carefully scoped Win32 compatibility layer over time.
- Provide an iOS interface using SwiftUI once the core is ready.

## Current milestone

The first milestone is a bounds-checked PE header inspector. It identifies the PE machine type and optional-header format; it does not load or execute the file.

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

Treat all EXE/DLL files as untrusted input. The current parser only reads header metadata and is not a sandbox or execution environment. Do not add executable loading or execution until memory boundaries, API isolation, resource limits, and process isolation have been designed.

## License

TBD. Choose a license before accepting outside contributions.
