# WinCompat

An experimental iOS-oriented Windows compatibility layer.

**Current status:** WinCompat can inspect PE32 (x86) and PE32+ (x64) executable metadata, parse normal import tables for both formats, map PE32 x86 images into bounded guest memory, apply PE32 HIGHLOW base relocations, and bind PE32 imports to registered guest API thunk addresses. It has a bounded 32-bit x86 interpreter prototype with virtual memory and stack integration. It does not yet load or run arbitrary Windows applications.

## Goals

- Inspect PE32 (x86) and PE32+ (x64) executable files.
- Build a portable C++ core.
- Add a CPU interpreter and a carefully scoped Win32 compatibility layer over time.
- Provide an iOS interface using SwiftUI once the core is ready.

## Current milestone

The PE inspection layer identifies executable architecture and reads structural metadata, including image base, entry-point RVA, alignment and image sizes, data directories, and section headers. It rejects a range of malformed layouts.

The PE metadata layer can parse the normal import directory for PE32 and PE32+. It reads imported DLL names, import-by-name entries and hints, and import-by-ordinal entries. It supports the OriginalFirstThunk-to-FirstThunk fallback, validates file-backed RVA ranges and string termination, and rejects malformed descriptor/thunk tables. This is metadata parsing only: DLL loading and API execution are not implemented.

The runtime API registry stores explicit guest thunk addresses for DLL exports by name or ordinal. Module lookup is case-insensitive, while exported function names retain exact matching. The PE32 import binder resolves every import before changing memory, reports missing DLLs separately from missing functions, verifies that registered thunk addresses are executable guest memory, and writes resolved addresses into the image's IAT. It temporarily enables writes to the relevant IAT section and restores the section's original permissions. Missing APIs or invalid thunk addresses leave the IAT unchanged. These are guest addresses, not host pointers or direct operating-system calls; actual Win32 API implementations and a guest-call dispatcher are not yet provided.

The PE32 x86 loader maps headers and section contents into bounded guest memory, zero-fills virtual section space without file-backed bytes, checks image/section ranges and overlapping mappings, and applies read/write/execute permissions after copying. Writable-and-executable sections are rejected. Mapping failures roll back regions created by the loader.

The loader can optionally place an image at a requested 64 KiB-aligned base. When the requested base differs from the preferred ImageBase, it parses the base-relocation directory and applies PE32 HIGHLOW relocations. ABSOLUTE entries are treated as padding. Unsupported relocation types, malformed relocation blocks, out-of-image targets, and targets outside mapped memory are rejected. Rebase attempts without a relocation directory fail without leaving partial mappings. This is still limited relocation support, not full PE loader compatibility.

The 32-bit CPU prototype supports NOP, immediate MOV, ADD/SUB/CMP, ModRM register and memory operands, MOV between registers and memory, AND/OR/XOR/TEST, PUSH/POP, and short and near JMP/Jcc forms. The ModRM decoder handles register-direct, base-plus-displacement, SIB scaled-index, and absolute disp32 addressing. Effective addresses are checked before guest-memory access. Arithmetic and logic flags support the implemented condition codes. Each run has an instruction budget.

Guest memory provides bounded 32-bit address mappings, read/write/execute permission metadata, checked access, overlap rejection, and a total allocation limit. Stack32 provides a downward-growing guest stack with PUSH/POP and checked ESP updates. The memory-aware interpreter keeps its ESP register synchronized with the supplied stack.

These are emulator building blocks, not yet a Windows executable runtime. Only explicitly registered guest thunk addresses can be bound; no standard Win32 API set is implemented yet. The interpreter has not been connected to fetch and execute instructions directly from mapped PE pages. The loader accepts PE32 x86 only; PE32+ x64 execution and import binding are not implemented.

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

The CI workflow builds and tests the portable C++ core on Ubuntu and macOS for pushes, pull requests, and manual runs. Parser, import parser, PE loader, import binder/API registry, CPU, memory/stack, and CPU-memory integration tests run with sanitizers enabled.

An iOS build workflow will be added after an Xcode project and signing strategy exist. Installing an app on a physical iPhone requires Apple signing/provisioning.

## Security

Treat all EXE/DLL files as untrusted input. The parser validates PE metadata and reads imported names only from file-backed ranges with bounded strings and table counts. The PE32 loader copies validated file ranges into bounded guest memory and applies only the supported PE32 HIGHLOW relocation form. Import binding accepts only registered guest thunk addresses that are marked executable; it never accepts host function pointers or invokes operating-system APIs. All imports are resolved before any IAT change, and section permissions are restored after binding. The interpreter runs only the documented instruction subset from an explicit byte buffer; it never executes guest bytes as host machine code or calls operating-system APIs. These components are not a complete emulator or a security sandbox; guest thunk dispatch, actual Win32 API behavior, instruction fetch from mapped pages, and broader compatibility still require additional design and testing.

## License

TBD. Choose a license before accepting outside contributions.
