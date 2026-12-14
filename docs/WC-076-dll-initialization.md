# WC-076: PE32+ DLL initialization design

## Goal

Add a bounded, explicit initialization phase for PE32+ DLLs loaded by
`GuestModuleManager64`. This milestone must not imply general Windows loader
compatibility or arbitrary application support.

## Current boundary

The module manager maps PE32+ DLLs, publishes direct exports, resolves recursive
dependencies, and binds imports. The bounded x64 executor routes guest calls to
registered API thunks. A dedicated DllMain runner now executes one process-attach
entry point with a temporary ABI-correct guest stack. Dependency-first
initialization ordering, per-module TLS setup, callback/DllMain sequencing, and
one-shot initialization state are implemented. Primary EXE TLS integration and the bounded entry-point execution handoff are
implemented. The process host still owns final process policy and teardown.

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
- A DLL with no entry point is skipped; an entry point outside registered executable regions is rejected.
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
- The coordinator prepares TLS once, executes each module's callbacks immediately before its DllMain, and rejects duplicate/re-entrant initialization.
- A partial guest initialization failure is latched and cannot be retried as though guest side effects had been rolled back.
- Callback execution uses the bounded multi-region executor and API dispatcher, and releases its temporary stack after each callback.

## Follow-up boundaries

The module manager retains validated TLS directory metadata and callback
RVAs. `allocateGuestTlsStorage64` now reserves non-overlapping, aligned guest mappings
for each TLS-bearing module and the module-indexed vector by searching a bounded
user-address range through `Memory64::mapFirstAvailable`. It releases every
reservation if a later reservation fails; successful mappings remain caller-owned.
`initializeGuestTlsForThread64` consumes those block/vector addresses, assigns
dense TLS indices in the supplied dependency-first order, publishes the vector
through the TEB, and returns validated callback addresses in module/PE order.
It rolls back blocks and index-slot writes if setup fails. `executeGuestTlsCallbacks64` now executes
those callbacks in order through the bounded x64 dispatcher, with the Windows
x64 callback arguments, shadow space, temporary stack, and TEB GS base. A callback failure stops the sequence and identifies the failing module.
`executeGuestDllMain64` now invokes one module's process-attach entry point via
the same bounded executor, supplies RCX/RDX/R8 and GS/stack ABI state, treats
RAX==0 as failure, skips a zero entry point, and releases its temporary stack.
`GuestDllInitialization64` now coordinates a dependency-first module snapshot:
it prepares all static TLS before guest code, then runs each module's TLS
callbacks followed by its DllMain. It is one-shot and synchronized: concurrent
or re-entrant attempts are rejected, successful initialization cannot be
repeated, and a partial failure latches the coordinator in Failed rather than
retrying arbitrary guest side effects. The caller may supply reserved guest addresses, or use the convenience overload
to allocate them automatically. The automatic path passes an explicit
pre-reserved-storage flag through TLS initialization, so pre-existing mappings
are reused only when the caller declares ownership; unrelated writable mappings
are never guessed to be TLS storage. Automatic reservations are released and
the TEB TLS pointer is cleared if DLL initialization fails. Process-startup integration, process detach coordination, and per-thread
attach/detach notifications are now implemented as bounded primitives.
Dynamic LoadLibrary from inside DllMain, loader-lock semantics, and complete
PEB loader lists remain out of scope.

## Acceptance

The implementation is complete only when the behavior above has focused
automated tests and the full Ubuntu/macOS CI matrix passes. Keep the pull
request draft until then.


## Process startup integration

`GuestProcessStartup64` accepts the successful PE32+ bootstrap result, a
dependency-first DLL snapshot from `GuestModuleManager64`, and primary EXE
metadata including its validated TLS directory. It reserves one combined TLS
vector and one block per TLS-bearing module, assigning static TLS index zero to the primary EXE and subsequent dense
indices to DLLs. This keeps the executable's TLS slot stable while preserving
dependency-first DLL callback/entry-point execution order. It publishes the vector before callbacks, executes DLL
TLS callbacks and DllMain in dependency-first order, then executes the primary
EXE's TLS callbacks. The EXE is deliberately excluded from DllMain. On success,
the result carries the bootstrap CPU state with RIP at the EXE entry point for
the caller to transfer into its execution loop. The `initializeFromImage` overload derives the EXE TLS directory from the
original PE file, obtains dependency-first DLL order and executable regions
from `GuestModuleManager64`, and invokes the same coordinator. The startup result retains each TLS block's exact mapping size, the TLS
vector size, and the TEB address. `releaseGuestProcessTls64` clears the TEB
TLS pointer when it still refers to this process's vector, unmaps the owned
blocks/vector, and retains metadata for any mapping whose unmap failed so
cleanup can be retried. A completed cleanup is idempotent. Failed
initialization clears the TEB TLS-vector pointer and releases the automatic
TLS mappings; guest side effects from callbacks or DllMain cannot be undone.


The primary EXE receives TLS index zero; DLL TLS indices follow in the
combined vector. This index assignment order is intentionally independent from
initialization order: DLL callbacks and DllMain still run dependency-first,
then EXE callbacks run last.

The process host can hand the returned state to `executeGuestProcess64`.
That bounded execution wrapper uses the combined executable-region list,
dispatches registered x64 API thunks, enforces a global instruction budget,
and reports success only when guest control flow reaches the process exit
sentinel. The host remains responsible for interpreting the returned exit code
and releasing process/thread resources.


## Process TLS teardown

A successful startup result records ownership metadata for every automatically
reserved TLS block and the module-indexed vector. The process host calls
`releaseGuestProcessTls64` after guest execution and any required detach
notifications. Teardown first clears the TEB TLS pointer if it still points to
the owned vector, then unmaps each TLS block and the vector using their exact
mapping sizes. If an unmap fails, remaining ownership metadata is preserved
for a retry. This helper does not issue TLS thread-detach callbacks or
DLL_PROCESS_DETACH; those notification sequences remain separate follow-up
work and must happen before storage is released.


## Detach notification primitives

The TLS callback and DllMain runners accept an explicit loader notification
reason. This allows the process host to issue `DLL_PROCESS_DETACH` (reason 0)
before calling `releaseGuestProcessTls64`. DllMain's FALSE return is treated
as a failure only for `DLL_PROCESS_ATTACH`; return values for detach
notifications are ignored. GuestProcessTeardown64 now coordinates these notifications: it runs the
primary EXE's TLS callbacks first, then walks DLLs in reverse dependency
initialization order, running each DLL's TLS callbacks before its DllMain.
It releases process TLS storage only after all notifications succeed. A
partial failure is latched to prevent repeating already-executed guest
notifications; the host may still explicitly release the retained TLS
mappings if it chooses not to continue teardown.


## Per-thread TLS and notifications

`GuestThreadTls64` allocates a distinct static TLS block set and module-indexed
vector for each guest thread. The supplied module layout must match process
startup order: primary EXE first, then DLLs in dependency-first order. The
module TLS index slots are populated with the same process-wide dense indices,
while each thread receives independent blocks and a distinct TEB vector.
The implementation publishes the vector through that thread's TEB only after
all TLS blocks and callback targets have been validated.

Thread attach notifications run for each DLL in dependency-first order:
its TLS callbacks execute in PE order, followed by its DllMain with
`DLL_THREAD_ATTACH` (2) and a null reserved argument. The primary EXE receives
its TLS callbacks after DLL notifications; it does not receive DllMain.

Thread detach runs the primary EXE's TLS callbacks first, then DLLs in reverse
dependency order, with each DLL's TLS callbacks before its DllMain using
`DLL_THREAD_DETACH` (3). After successful notifications,
`releaseGuestProcessTls64` clears only that thread's TEB vector pointer and
releases its owned TLS mappings. Duplicate attach/detach attempts are rejected.

If a thread notification fails after TLS storage has been published, the
thread object latches a failed state and retains ownership metadata. The host
may call `releaseAfterFailure` to force-release those mappings when it elects
not to retry guest notifications. This forced cleanup does not undo guest-side
effects from notifications that already ran. Tests cover two simultaneously
live guest threads with distinct TLS vectors, notification arguments and
ordering, normal detach, duplicate detach rejection, and forced cleanup after
a failed attach notification.


## Per-thread x64 static TLS and notifications

`GuestThreadTls64` owns one thread's independently allocated TLS blocks and
module-indexed vector. It validates that the supplied module layout matches
the process-wide order (primary EXE first, then dependency-first DLLs), uses
the same static TLS indices already written into each image, allocates a
separate zero-filled block for each TLS-bearing module, and publishes the
vector through that thread's TEB at offset `0x58`.

Thread attach sends `DLL_THREAD_ATTACH` (reason 2) to each DLL in
dependency-first order, running that DLL's TLS callbacks before its DllMain.
The primary EXE receives its TLS callbacks after the DLL notifications but
does not receive DllMain. Thread detach sends `DLL_THREAD_DETACH` (reason 3)
to the EXE TLS callbacks first, then sends DLL TLS callbacks and DllMain in
reverse dependency order. DllMain return values are ignored for thread
notifications. TLS mappings are released only after all detach notifications
complete successfully.

Each `GuestThreadTls64` instance is one-shot and synchronized. A failed
notification latches the instance in Failed and retains its storage; the host
can call `releaseAfterFailure` to clear the TEB pointer and free retained
mappings without replaying guest callbacks. The helper is currently a
standalone lifecycle primitive: the x64 process/thread host must create one
instance per guest thread, call attach after its TEB is ready, and call detach
before destroying the thread TEB. This does not yet implement a full x64
scheduler or automatically hook Win32 thread creation/termination.
