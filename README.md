# WinCompat

An experimental iOS-oriented Windows compatibility layer.

**Current status:** WinCompat can inspect PE32 (x86) and PE32+ (x64) executable metadata, parse normal import tables for both formats, map PE32 x86 images into bounded guest memory, and apply PE32 HIGHLOW base relocations. It has a bounded 32-bit x86 interpreter prototype with virtual memory and stack integration. It does not yet load or run arbitrary Windows applications.

## Goals

- Inspect PE32 (x86) and PE32+ (x64) executable files.
- Build a portable C++ core.
- Add a CPU interpreter and a carefully scoped Win32 compatibility layer over time.
- Provide an iOS interface using SwiftUI once the core is ready.

## Current milestone

The PE inspection layer identifies executable architecture and reads structural metadata, including image base, entry-point RVA, alignment and image sizes, data directories, and section headers. It rejects a range of malformed layouts.

The PE metadata layer can parse the normal import directory for PE32 and PE32+. It reads imported DLL names, import-by-name entries and hints, and import-by-ordinal entries. It supports the OriginalFirstThunk-to-FirstThunk fallback, validates file-backed RVA ranges and string termination, and rejects malformed descriptor/thunk tables. This is metadata parsing only: DLL loading, API lookup, and writing resolved addresses into the IAT are not implemented.

The PE32 x86 loader maps headers and section contents into bounded guest memory, zero-fills virtual section space without file-backed bytes, checks image/section ranges and overlapping mappings, and applies read/write/execute permissions after copying. Writable-and-executable sections are rejected. Mapping failures roll back regions created by the loader.

The loader can optionally place an image at a requested 64 KiB-aligned base. When the requested base differs from the preferred ImageBase, it parses the base-relocation directory and applies PE32 HIGHLOW relocations. ABSOLUTE entries are treated as padding. Unsupported relocation types, malformed relocation blocks, out-of-image targets, and targets outside mapped memory are rejected. Rebase attempts without a relocation directory fail without leaving partial mappings. This is still limited relocation support, not full PE loader compatibility.

The 32-bit CPU prototype supports NOP, immediate MOV, ADD/SUB/CMP, ModRM register and memory operands, MOV between registers and memory, AND/OR/XOR/TEST, PUSH/POP, and short and near JMP/Jcc forms. The ModRM decoder handles register-direct, base-plus-displacement, SIB scaled-index, and absolute disp32 addressing. Effective addresses are checked before guest-memory access. Arithmetic and logic flags support the implemented condition codes. Each run has an instruction budget.

Guest memory provides bounded 32-bit address mappings, read/write/execute permission metadata, checked access, overlap rejection, and a total allocation limit. Stack32 provides a downward-growing guest stack with PUSH/POP and checked ESP updates. The memory-aware interpreter keeps its ESP register synchronized with the supplied stack.

These are emulator building blocks, not yet a Windows executable runtime. Imports are parsed but not resolved, Windows APIs are not implemented, and the interpreter has not been connected to fetch and execute instructions directly from mapped PE pages. The loader accepts PE32 x86 only; PE32+ x64 execution is not implemented.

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

The CI workflow builds and tests the portable C++ core on Ubuntu and macOS for pushes, pull requests, and manual runs. Parser, import parser, PE loader, CPU, memory/stack, and CPU-memory integration tests run with sanitizers enabled.

An iOS build workflow will be added after an Xcode project and signing strategy exist. Installing an app on a physical iPhone requires Apple signing/provisioning.

## Security

Treat all EXE/DLL files as untrusted input. The parser validates PE metadata and reads imported names only from file-backed ranges with bounded strings and table counts. The PE32 loader only copies validated file ranges into bounded guest memory, applies only the supported PE32 HIGHLOW relocation form, and does not execute guest code, resolve imports, or call operating-system APIs. Section memory permissions are applied after copying and relocation, and writable-plus-executable sections are rejected. The interpreter runs only the documented instruction subset from an explicit byte buffer; it never executes guest bytes as host machine code or calls operating-system APIs. ModRM/SIB effective addresses are calculated with checked 32-bit bounds and all data accesses pass through guest-memory permission checks. The instruction budget and memory capacity constrain work and storage. These components are not a complete emulator or a security sandbox; import resolution, instruction fetch from mapped pages, a limited API environment, and broader compatibility still require additional design and testing.

## License

TBD. Choose a license before accepting outside contributions.
