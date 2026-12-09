# WinCompat

An experimental iOS-oriented Windows compatibility layer.

**Current status:** WinCompat can inspect PE32 (x86) and PE32+ (x64) executable metadata. It has an early, bounded 32-bit x86 interpreter plus guest memory and stack prototypes. The interpreter can now use the guest memory and stack in a bounded execution mode. It does not load or run arbitrary Windows applications.

## Goals

- Inspect PE32 (x86) and PE32+ (x64) executable files.
- Build a portable C++ core.
- Add a CPU interpreter and a carefully scoped Win32 compatibility layer over time.
- Provide an iOS interface using SwiftUI once the core is ready.

## Current milestone

The PE inspection layer identifies the executable architecture and reads structural metadata, including the image base, entry-point RVA, alignment and image sizes, standard data directories, and section headers. It checks that section data ranges fit inside the supplied file and rejects several malformed layouts.

The 32-bit CPU prototype supports NOP, MOV register/immediate, ADD/SUB/CMP EAX with an immediate, absolute MOV to/from EAX, PUSH/POP registers, PUSH immediate, and short JMP/JZ/JNZ. Arithmetic status flags are updated for ADD/SUB/CMP. Each run has an instruction budget and rejects unsupported or truncated instructions and invalid branch targets.

The guest-memory layer provides bounded 32-bit address mappings, read/write permissions, checked byte and 32-bit access, overlap rejection, and an overall allocation limit. The stack layer uses a mapped guest region and implements downward-growing 32-bit pushes and pops with overflow and underflow checks. In memory-aware CPU mode, ESP is initialized from and kept synchronized with the supplied Stack32 object.

These are emulator building blocks, not yet a Windows executable runtime. The PE parser and CPU interpreter are not connected to a process loader: PE sections are not mapped, imports are not resolved, and Windows APIs are not implemented.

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

An iOS build workflow will be added after an Xcode project and signing strategy exist. GitHub-hosted macOS runners can compile and test an iOS target, but installing it on a physical iPhone requires Apple signing/provisioning.

## Security

Treat all EXE/DLL files as untrusted input. The parser reads and validates metadata. The CPU prototype only interprets its documented instruction subset from an explicit byte buffer; it does not invoke host code or call operating-system APIs. Guest memory stores bytes in bounded host-managed buffers, validates every access against mapped regions and permissions, and does not expose host pointers. The instruction budget and memory capacity constrain work and storage, but these components are not a complete emulator or a security sandbox. Further stages must add carefully validated loader mappings, execution permissions, broader instruction support, and a limited API environment before any Windows executable can run.

## License

TBD. Choose a license before accepting outside contributions.
