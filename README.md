# WinCompat

An experimental iOS-oriented Windows compatibility layer.

**Current status:** WinCompat can inspect PE32 (x86) and PE32+ (x64) executable metadata, parse normal import tables for both formats, map PE32 x86 images into bounded guest memory, apply PE32 HIGHLOW base relocations, bind PE32 imports to registered guest API thunk addresses, resolve forwarded PE exports by name or ordinal (including chains), and dispatch explicitly registered guest API handlers. Its bounded x86 interpreter can now fetch instructions from executable guest memory and supports CALL/RET. It has an initial set of thirty-four Win32 APIs and can map supported PE32 DLLs from the guest virtual filesystem, recursively load dependencies, and run bounded DLL initialization entry points when an execution context is configured, but it does not yet load or run arbitrary Windows applications.

## Goals

- Inspect PE32 (x86) and PE32+ (x64) executable files.
- Build a portable C++ core.
- Add a carefully scoped Win32 compatibility layer over time.
- Provide an iOS interface using SwiftUI once the core is ready.

## Current milestone

The PE inspection layer identifies executable architecture and reads structural metadata, including image base, entry-point RVA, alignment and image sizes, data directories, and section headers. It rejects a range of malformed layouts.

The PE metadata layer can parse the normal import directory for PE32 and PE32+. It reads imported DLL names, import-by-name entries and hints, and import-by-ordinal entries. It supports the OriginalFirstThunk-to-FirstThunk fallback, validates file-backed RVA ranges and string termination, and rejects malformed descriptor/thunk tables. This is metadata parsing only: DLL loading and API execution are not implemented.

The runtime API registry stores explicit guest thunk addresses or resolved guest addresses for DLL exports by name or ordinal. Module lookup is case-insensitive, while exported function names retain exact matching. The PE32 import binder resolves every import before changing memory, reports missing DLLs separately from missing functions, verifies that registered thunk addresses are executable guest memory, and writes resolved addresses into the image's IAT. It temporarily enables writes to the relevant IAT section and restores the section's original permissions.

The guest API dispatcher maps explicitly registered executable guest thunk addresses to trusted compatibility handlers. Handlers receive CPU state and bounded guest memory rather than host pointers from the EXE. The dispatcher validates the CALL return address, runs the handler, applies configured cdecl/stdcall-style stack cleanup, and resumes the guest at the saved return address. A thunk address used for import binding must also be registered with the dispatcher to make that API callable. Unregistered external calls fail rather than jumping to arbitrary addresses.

The initial Win32 set registers ten APIs for both `kernel32.dll` and `kernelbase.dll`: `GetLastError`, `SetLastError`, `GetTickCount`, `GetTickCount64`, `GetCurrentProcessId`, `GetCurrentThreadId`, `IsDebuggerPresent`, `QueryPerformanceCounter`, `QueryPerformanceFrequency`, and `GetSystemTimeAsFileTime`. A second set adds `VirtualAlloc`, `VirtualProtect`, `VirtualFree`, `GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapSize`, `HeapValidate`, and `HeapFree` for both modules. These handlers use bounded guest-memory reads/writes and explicit guest thunk slots. The runtime now has an isolated PE32 guest-thread scheduler foundation. Each guest thread stores its own CPU registers, instruction pointer, stack, state and exit code. Ready threads run in bounded instruction quanta in round-robin order, and an infinite wait can cooperatively drive the scheduler with a global instruction budget. A thread start routine receives one parameter and returns through the Windows stdcall-style `RET 4` convention. This is not preemptive host-thread concurrency: scheduling occurs cooperatively when the host runtime invokes the scheduler or a guest thread waits. `CreateThread`, `ExitThread`, `GetExitCodeThread`, and `WaitForSingleObject` are registered for `kernel32.dll` and `kernelbase.dll`; `CloseHandle` can close either file or thread handles when the file API installer is given the scheduler. `CreateThread` supports normal (not suspended) starts with bounded private stacks, and child-thread `ExitThread` terminates the active guest execution slice. Guest thread handles currently reuse their thread IDs and the scheduler allows at most 64 open thread handles. The primary thread is still owned by the process runner and cannot yet be terminated through `ExitThread`. Infinite waits cooperatively spend a bounded instruction budget, zero-timeout waits poll, and finite nonzero wall-clock timeouts currently return immediately as unsignaled. Security attributes, `CREATE_SUSPENDED`, synchronization objects, true preemptive concurrency and per-thread last-error storage are not implemented. `GetCurrentThreadId` follows the scheduler's active guest thread ID. The core API environment otherwise retains one primary-thread context. The clock model remains monotonic uptime, a 1 GHz performance-counter frequency, and UTC FILETIME values. The virtual-memory manager supports page-rounded allocations, 64 KiB allocation alignment, reserve/commit/decommit/release, and a limited set of page protections. `VirtualProtect` changes page-rounded protections within a committed virtual or heap allocation and writes the previous protection to guest memory. `VirtualAlloc` commit/decommit still operates on one complete reservation; guard pages, `VirtualQuery`, and additional allocation flags are not implemented. The process heap currently allocates page-backed guest blocks rather than implementing the Windows heap's coalescing allocator. It supports `HEAP_ZERO_MEMORY` and `HEAP_NO_SERIALIZE`; `HeapReAlloc` can move and grow blocks while preserving existing contents, `HeapSize` reports the page-rounded backing size, and `HeapValidate` checks the modeled heap handle and blocks. The first file-I/O set adds `CreateFileA`, `ReadFile`, `WriteFile`, `CloseHandle`, `GetFileSize`, and `SetFilePointer` over a case-insensitive in-memory virtual filesystem. It supports synchronous reads/writes, file handles, basic creation dispositions, and per-handle file positions. Host filesystem access, directory enumeration, deletion, Unicode `CreateFileW`, sharing enforcement, overlapped I/O, and persistent storage are not implemented yet. `LoadLibraryA`, `FreeLibrary`, `GetModuleHandleA`, `GetProcAddress`, and `GetModuleFileNameA` are implemented for mapped PE32 DLLs and built-in kernel32/kernelbase API modules. The loader discovers imported DLLs in the importing DLL's virtual folder, then checks the virtual filesystem root, and recursively loads dependencies before binding the parent's IAT. It registers exports before loading dependencies, so circular import graphs can bind against the module already being loaded. A failed dependency load rolls back the current module; dependencies successfully loaded earlier in the same top-level load transaction are also rolled back. This currently supports a bounded module registry and simple same-folder/root lookup only; there is no Windows search-path model, API-set redirection, or system DLL catalog. `DllMain(DLL_PROCESS_ATTACH)` now runs after dependency loading and IAT binding when a bounded CPU/stack/API-dispatch context is configured. Newly attached dependencies receive `DLL_PROCESS_DETACH` if a later module rejects attachment, before the current load transaction is rolled back. DLLs with a nonzero entry point are rejected when no execution context is configured. DllMain execution can now route CALL/RET and relative JMPs among the executable sections of all currently loaded DLLs, including imported dependency exports. External calls outside those guest-code regions are serviced only through registered API thunks. `FreeLibrary` maintains explicit `LoadLibraryA` reference counts and tracks imported and forwarded dependencies. Once the final explicit reference is released, the loader traces dependency reachability from all remaining live roots, calls `DllMain(DLL_PROCESS_DETACH)` on newly unreachable modules, then unregisters and unmaps them. This graph-based collection also handles unreachable circular dependency groups. Built-in kernel32/kernelbase pseudo handles are permanent and `FreeLibrary` treats them as a successful no-op. `GetModuleHandleA` does not add a reference, and loader re-entry from DllMain callbacks is rejected with `ERROR_BUSY`. PE32+ module loading and execution of code across DLL image regions remain future work. Environment variables, console, windows, and networking APIs remain future work.

The CPU prototype supports NOP, immediate MOV, ADD/SUB/CMP, ModRM register and memory operations, AND/OR/XOR/TEST, PUSH/POP, short and near branches, direct and indirect CALL, and RET/RET imm16. DLL entry execution uses a caller-supplied guest stack, a per-call instruction budget, and the registered API dispatcher. The run32FromMemory function fetches a bounded executable code region from guest memory and keeps EIP as an absolute guest address. The memory interpreter snapshots one executable section per interpreter slice, while the runtime dispatcher routes control flow among a validated set of non-overlapping executable sections. Dynamically self-modifying code and arbitrary executable host memory are not supported. The interpreter has an instruction budget.

The PE32 x86 loader maps headers and section contents into bounded guest memory, zero-fills virtual section space without file-backed bytes, checks image/section ranges and overlapping mappings, and applies read/write/execute permissions after copying. Writable-and-executable sections are rejected. Mapping failures roll back regions created by the loader.

The loader can optionally place an image at a requested 64 KiB-aligned base. When the requested base differs from the preferred ImageBase, it parses the base-relocation directory and applies PE32 HIGHLOW relocations. ABSOLUTE entries are treated as padding. Unsupported relocation types, malformed relocation blocks, out-of-image targets, and targets outside mapped memory are rejected. Rebase attempts without a relocation directory fail without leaving partial mappings.

These are still emulator building blocks, not a complete Windows executable runtime. Only explicitly registered guest thunk addresses can be dispatched; broad Win32 API compatibility remains future work. PE32+ x64 execution/import binding, DLL loading, a full process environment, and broader compatibility remain future work.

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

The CI workflow builds and tests the portable C++ core on Ubuntu and macOS for pushes, pull requests, and manual runs. Parser, import parser, PE loader, import binder/API registry, API dispatcher, core and memory-management Win32 APIs, CPU, memory/stack, and CPU-memory integration tests run with sanitizers enabled.

An iOS build workflow will be added after an Xcode project and signing strategy exist. Installing an app on a physical iPhone requires Apple signing/provisioning.

## Security

Treat all EXE/DLL files as untrusted input. The parser validates PE metadata and reads imported names only from file-backed ranges with bounded strings and table counts. The PE32 loader copies validated file ranges into bounded guest memory and applies only the supported PE32 HIGHLOW relocation form. Import binding accepts only registered guest thunk addresses that are marked executable; it never accepts host function pointers. The dispatcher invokes only explicitly registered host compatibility handlers and validates the guest return address and stack cleanup. The interpreter fetches instructions only from guest memory marked executable, never executes guest bytes as host machine code, and enforces an instruction budget. These components are not a complete emulator or a security sandbox; actual Win32 API coverage, multiple code-section routing, a full process environment, and broader compatibility still require additional design and testing.

## License

TBD. Choose a license before accepting outside contributions.
