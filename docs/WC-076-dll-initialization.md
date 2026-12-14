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

1. Preserve a stable snapshot of loaded modules, entry-point metadata, and validated PE32+ TLS directory/callback metadata.
2. Initialize dependencies before importers. The current recursive loader
   inserts a parent before descending into dependencies, so initialization
   order must be derived explicitly rather than assuming vector order.
3. Skip modules whose entry-point RVA is zero.
4. For each module with static TLS, initialize its thread TLS block and publish the complete TEB TLS vector before invoking any callback.
5. Execute TLS callbacks in PE order with DLL_PROCESS_ATTACH before that module's DllMain; do not execute DllMain when TLS setup or a callback fails.
6. Invoke each nonzero DLL entry point using the Windows x64 ABI:
   - RCX = DLL image base
   - RDX = DLL_PROCESS_ATTACH (1)
   - R8 = reserved pointer (0 for process attach)
   - guest stack has a return address and at least 32 bytes of shadow space
   - entry RSP obeys the Windows x64 16-byte alignment convention
7. Route calls through the bounded multi-region executor and registered API
   dispatcher; do not call guest addresses as host function pointers.
8. Treat a FALSE return from DllMain as initialization failure.
9. On failure, stop initialization and report the failing module. Do not claim
   that rolling back already-run guest side effects is possible. Keep mapped
   module cleanup and registry rollback behavior explicit.
10. Track per-module initialization state to prevent duplicate
   DLL_PROCESS_ATTACH notifications.
11. Reject re-entrant or concurrent initialization until a defined loader-lock
   model exists.

## Ordering and cycles

The module manager supports circular dependency graphs by publishing a module
before recursively loading its dependencies. For initialization, use a
three-state traversal (unvisited, visiting, initialized) over the recorded
dependency edges. A back-edge to a visiting node is not initialized twice;
the node is initialized once after its dependencies that are not part of the
cycle. Document this bounded cycle policy and test it.

## Test plan

- DLL with no entry point and no TLS callbacks is treated as successfully initialized without a guest call.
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
- Per-thread TLS setup assigns dense indices, publishes the TEB vector only after all blocks are ready, and rolls back on failure.
- TLS callbacks execute in dependency-first module order and PE callback order with DLL_PROCESS_ATTACH arguments.
- Callback execution uses the bounded multi-region executor and API dispatcher, and releases its temporary stack after each callback.

## Follow-up boundaries

The module manager retains validated TLS directory metadata and callback
RVAs. `initializeGuestTlsForThread64` creates one static TLS block per
TLS-bearing module, assigns dense TLS indices in the supplied dependency-first
order, publishes the module-indexed pointer vector through the TEB, and returns
validated callback addresses in module/PE order. It rolls back blocks and
index-slot writes if setup fails. The caller must reserve non-overlapping guest
addresses for blocks and the vector. `executeGuestTlsCallbacks64` now executes
those callbacks in order through the bounded x64 dispatcher, with the Windows
x64 callback arguments, shadow space, temporary stack, and TEB GS base. A
callback failure stops the sequence and identifies the failing module. DllMain
execution is still blocked until the loader initialization orchestration and
its failure semantics are connected and tested. Thread attach/detach, DLL_PROCESS_DETACH, dynamic LoadLibrary from
inside DllMain, loader-lock semantics, and complete PEB loader lists remain
out of scope.

## Acceptance

The implementation is complete only when the behavior above has focused
automated tests and the full Ubuntu/macOS CI matrix passes. Keep the pull
request draft until then.
