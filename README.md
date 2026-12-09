# WinCompat

An experimental iOS-oriented Windows compatibility layer.

**Current status:** WinCompat can inspect PE32 (x86) and PE32+ (x64) executable metadata. It also has an early, bounded 32-bit x86 interpreter prototype and a bounded guest-memory/stack prototype. It does not load or execute Windows programs.

## Goals

- Inspect PE32 (x86) and PE32+ (x64) executable files.
- Build a portable C++ core.
- Add a CPU interpreter and a carefully scoped Win32 compatibility layer over time.
- Provide an iOS interface using SwiftUI once the core is ready.

## Current milestone

The PE inspection layer identifies the executable architecture and reads structural metadata, including the image base, entry-point RVA, alignment and image sizes, standard data directories, and section headers. It checks that section data ranges fit inside the supplied file and rejects several malformed layouts.

The CPU prototype executes a deliberately small 32-bit x86 subset from an explicitly supplied byte buffer: NOP, MOV register/immediate, ADD EAX/immediate, and SUB EAX/immediate. It maintains virtual general-purpose registers, EIP, and the arithmetic flags used by those operations. Each run has an instruction budget and rejects unsupported or truncated instructions.

The guest-memory prototype provides bounded 32-bit address mappings, read/write permissions, checked byte and 32-bit access, overlap rejection, and an overall allocation limit. The stack prototype uses a mapped guest region and implements downward-growing 32-bit PUSH/POP operations with overflow and underflow checks.

These are independent building blocks, not yet a Windows executable runtime. The PE parser, interpreter, guest memory, and stack are not integrated into a process loader. PE sections are not mapped, imports are not resolved, and Windows APIs are not implemented.

## Build

Requires CMake 3.20+ and a C++20 compiler.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

For AddressSanitizer and UndefinedBehaviorSanitizer on Clang or GCC:

```sh
cmake -S . -B build-sanitize -DCMAKE_BUILD_TYPE=Debug -DWINCOMPAT_ENABLE_SANITIZERS=ON
cmake --build build-sanitize --parallel
ctest --test-dir build-sanitize --output-on-failure
```

## GitHub Actions

The CI workflow builds and tests the portable C++ core on Ubuntu and macOS for pushes, pull requests, and manual runs. The PE parser, CPU interpreter, and guest-memory/stack tests run with sanitizers enabled.

An iOS build workflow will be added after an Xcode project and signing strategy exist. GitHub-hosted macOS runners can compile and test an iOS target, but installing it on a physical iPhone requires Apple signing/provisioning.

## Security

Treat all EXE/DLL files as untrusted input. The parser reads and validates metadata. The CPU prototype only interprets its documented instruction subset in virtual registers; it does not invoke host code, access host memory through emulated instructions, or call operating-system APIs. Guest memory stores bytes in bounded host-managed buffers, checks every access against mapped regions and permissions, and does not expose host pointers. The instruction budget and memory capacity limit work and storage, but these prototypes are not a complete emulator or a security sandbox. Do not connect arbitrary PE loading, broader memory operands, system calls, or Win32 API execution until process isolation, API permissions, and resource limits have been designed and reviewed.

## License

TBD. Choose a license before accepting outside contributions.
