# WC-076: PE32+ DLL initialization design

## Goal

Add a bounded, explicit initialization phase for PE32+ DLLs loaded by
`GuestModuleManager64`. This milestone must not imply general Windows loader
compatibility or arbitrary application support.

## Current boundary

The current module manager maps PE32+ DLLs, publishes direct exports, resolves
recursive dependencies, and binds imports. It does not execute DLL entry points.
The process bootstrap already creates the initial x64 CPU state, stack, PEB,
TEB, and executable-region list. The x64 dispatcher can route guest calls to
registered API thunks.

## Required behavior

1. Preserve a stable snapshot of loaded modules and their entry-point metadata.
2. Initialize dependencies before importers. The current recursive loader
   inserts a parent before descending into dependencies, so initialization
   order must be derived explicitly rather than assuming vector order.
3. Skip modules whose entry-point RVA is zero.
4. Invoke each nonzero DLL entry point using the Windows x64 ABI:
   - RCX = DLL image base
   - RDX = DLL_PROCESS_ATTACH (1)
   - R8 = reserved pointer (0 for process attach)
   - guest stack has a return address and at least 32 bytes of shadow space
   - entry RSP obeys the Windows x64 16-byte alignment convention
5. Route calls through the bounded multi-region executor and registered API
   dispatcher; do not call guest addresses as host function pointers.
6. Treat a FALSE return from DllMain as initialization failure.
7. On failure, stop initialization and report the failing module. Do not claim
   that rolling back already-run guest side effects is possible. Keep mapped
   module cleanup and registry rollback behavior explicit.
8. Track per-module initialization state to prevent duplicate
   DLL_PROCESS_ATTACH notifications.
9. Reject re-entrant or concurrent initialization until a defined loader-lock
   model exists.

## Ordering and cycles

The module manager supports circular dependency graphs by publishing a module
before recursively loading its dependencies. For initialization, use a
three-state traversal (unvisited, visiting, initialized) over the recorded
dependency edges. A back-edge to a visiting node is not initialized twice;
the node is initialized once after its dependencies that are not part of the
cycle. Document this bounded cycle policy and test it.

## Test plan

- DLL with no entry point is treated as successfully initialized without a call.
- One DLL receives the exact process-attach arguments and returns TRUE.
- A DLL returning FALSE causes a structured failure naming that module.
- A dependency initializes before its importer.
- Circular dependencies do not recurse forever or double-initialize.
- Repeated initialization does not send a second process-attach notification.
- Entry points outside executable mapped sections are rejected.
- Stack alignment, return sentinel, and shadow-space bounds are validated.
- API calls made by DllMain can be dispatched through registered x64 thunks.
- Instruction-budget exhaustion and invalid control flow fail closed.
- Failure does not leave temporary invocation-stack mappings behind.

## Follow-up boundaries

TLS callbacks must run before DLL entry points according to loader semantics;
that ordering is deliberately a separate follow-up unless the PE32+ TLS
initialization path is integrated in this milestone. Thread attach/detach,
DLL_PROCESS_DETACH, dynamic LoadLibrary from inside DllMain, loader-lock
semantics, and complete PEB loader lists are also out of scope.

## Acceptance

The implementation is complete only when the behavior above has focused
automated tests and the full Ubuntu/macOS CI matrix passes. Keep the pull
request draft until then.
