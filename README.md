# WinCompat

An experimental iOS-oriented Windows compatibility layer.

**Current status:** WinCompat can inspect PE32 (x86) and PE32+ (x64) executable metadata. It has a bounded 32-bit x86 interpreter prototype with virtual memory and stack integration. It does not yet load or run arbitrary Windows applications.

## Goals

- Inspect PE32 (x86) and PE32+ (x64) executable files.
- Build a portable C++ core.
- Add a CPU interpreter and a carefully scoped Win32 compatibility layer over time.
- Provide an iOS interface using SwiftUI once the core is ready.

## Current milestone

The PE inspection layer identifies executable architecture and reads structural metadata, including image base, entry-point RVA, alignment and image sizes, data directories, and section headers. It rejects a range of malformed layouts.

The 32-bit CPU prototype supports NOP, immediate MOV, ADD/SUB/CMP, ModRM register and memory operands, MOV between registers and memory, AND/OR/XOR/TEST, PUSH/POP, and short and near JMP/Jcc forms. The ModRM decoder handles register-direct, base-plus-displacement, SIB scaled-index, and absolute disp32 addressing. Effective addresses are checked before guest-memory access. Arithmetic and logic flags support the implemented condition codes. Each run has an instruction budget.

Guest memory provides bounded 32-bit address mappings, read/write permissions, checked access, overlap rejection, and a total allocation limit. Stack32 provides a downward-growing guest stack with PUSH/POP and checked ESP updates. The memory-aware interpreter keeps its ESP register synchronized with the supplied stack.

These are emulator building blocks, not yet a Windows executable runtime. The PE parser and interpreter are not integrated into a process loader: PE sections are not mapped from an EXE, imports are not resolved, and Windows APIs are not implemented.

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

The CI workflow builds and tests the portable C++ core on Ubuntu and macOS for pushes, pull requests, and manual runs. Parser, CPU, memory/stack, and CPU-memory integration tests run with sanitizers enabled.

An iOS build workflow will be added after an Xcode project and signing strategy exist. Installing an app on a physical iPhone requires Apple signing/provisioning.

## Security

Treat all EXE/DLL files as untrusted input. The parser reads and validates metadata. The interpreter runs only the documented instruction subset from an explicit byte buffer; it never executes guest bytes as host machine code or calls operating-system APIs. ModRM/SIB effective addresses are calculated with checked 32-bit bounds and all data accesses pass through the guest-memory permission checks. The instruction budget and memory capacity constrain work and storage. These components are not a complete emulator or a security sandbox; loader mappings, executable-page policy, broader instruction support, and a limited API environment still require additional design and testing.

## License

TBD. Choose a license before accepting outside contributions.
