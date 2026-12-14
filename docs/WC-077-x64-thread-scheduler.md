# WC-077: x64 guest thread scheduler integration

## Goal

Connect the WC-076 per-thread x64 TLS lifecycle to a bounded cooperative
scheduler. The scheduler is responsible for guest CPU contexts and scheduling
policy; it must not pretend to provide preemptive host-thread concurrency.

## Existing foundations

- `CpuState64` stores the 16 general-purpose registers, RIP/RFLAGS, and FS/GS
  bases.
- `Memory64` provides bounded guest mappings and permission-checked access.
- `run64WithApiDispatch` executes across registered executable regions and
  dispatches explicit API thunks.
- `GuestProcessStartup64` produces the primary thread's initialized CPU state,
  TEB address, TLS vector, and process-wide module layout.
- `GuestThreadTls64` owns one thread's independent static TLS blocks/vector
  and provides attach/detach notifications.

The existing `GuestThreadScheduler32` is a behavioral reference only. Its
32-bit CPU state, stack, TEB, and API types must not leak into the x64 design.

## Phase 1: scheduler core

Introduce `GuestThreadScheduler64` with:

- A primary-thread registration path that adopts the CPU state and stack
  produced by process startup without taking ownership of process-wide TLS.
- Bounded child-thread creation with a private guest stack, initial RIP,
  Windows x64 argument register (RCX), and a synthetic thread-return
  continuation.
- Per-thread CPU state, stack mapping ownership, ID, lifecycle state, exit
  code, and instruction accounting.
- Deterministic round-robin scheduling with a per-quantum instruction limit
  and a process-wide instruction budget.
- Explicit stop/failure reporting for unsupported instructions, invalid
  control flow, API-dispatch failure, and budget exhaustion.
- Safe cleanup of a child stack after termination; no release of process-owned
  mappings.

## Phase 2: TEB and TLS lifecycle integration

The scheduler must accept a host-supplied thread lifecycle adapter rather than
hard-code process layout policy. For each child thread:

1. Allocate and initialize that thread's TEB, including stack bounds,
   ClientId, self pointer, PEB pointer, and GS base.
2. Construct one `GuestThreadTls64` using the process-wide module layout.
3. Run TLS callbacks and DLL_THREAD_ATTACH before making the thread runnable.
4. On exit, run EXE TLS callbacks and DLL_THREAD_DETACH/DllMain notifications
   in the WC-076-defined reverse order before releasing TLS mappings and TEB.
5. If guest notifications fail, latch the thread as failed and expose explicit
   forced cleanup; never replay callbacks automatically.

The primary thread remains owned by the process runner. Scheduler teardown
must not issue duplicate process detach notifications or free its process TLS.

## Phase 3: Win32 API integration

Only after the scheduler lifecycle is stable, add x64 implementations for
CreateThread, ExitThread, GetCurrentThreadId, GetExitCodeThread,
WaitForSingleObject, and CloseHandle. Keep API semantics explicitly bounded:
no suspended starts, security attributes, APC delivery, or preemptive
concurrency unless separately implemented and tested.

## Invariants

- Every guest thread has a unique TEB, stack, CPU context, and TLS vector.
- All threads share process-wide static TLS indices, but never share a
  thread's TLS blocks or vector.
- GS base always refers to the currently executing thread's TEB.
- A thread is not runnable until TEB and TLS attach setup succeeds.
- Thread detach notifications run at most once, even after partial failure.
- A thread's mappings are released only by the owner that allocated them.
- Guest code is executed only by the bounded interpreter and API dispatcher.
- Every scheduling path consumes a bounded instruction budget.

## Tests

- Primary-thread registration preserves the startup RIP/RSP and GS base.
- Child threads receive distinct stacks, CPU contexts, TEBs, and TLS vectors.
- Round-robin order is deterministic and each quantum respects its budget.
- API calls and cross-region control flow work from child contexts.
- A child return/ExitThread terminates only that child.
- Attach failure prevents the child from becoming runnable and cleans up
  without replaying guest callbacks.
- Detach failure is latched; forced cleanup releases only child-owned mappings.
- Two simultaneously live threads cannot observe each other's static TLS.
- Invalid start addresses, stack exhaustion, duplicate IDs, and instruction
  budget exhaustion fail closed.
- Full Ubuntu/macOS CI passes before the PR is marked ready.

## Explicit non-goals

This milestone does not implement Windows kernel scheduling, host threads,
preemptive execution, loader-lock semantics, dynamic LoadLibrary re-entry from
DllMain, APCs, fibers, or complete Windows thread-object semantics.


## Implementation progress (2026-12-14)

Implemented in the current branch:

- A bounded x64 round-robin scheduler with independent `CpuState64` and
  guest stacks for worker threads.
- Initial x64 Win32 thread APIs: `CreateThread`, `GetExitCodeThread`,
  `CloseHandle`, and `ExitThread`, including an end-to-end guest-code
  `ExitThread` test.
- Windows x64 entry-state setup: RCX carries the start parameter, RSP has the
  required entry alignment, and the return sentinel terminates the worker.
- Per-quantum execution through `run64WithApiDispatch`, with instruction
  budget exhaustion preserving the worker context for its next quantum.
- Thread information, exit-code capture, handle close, and stack cleanup.
- A pre-runnable thread-created hook that can allocate a TEB/TLS vector and
  assign the worker's GS base, plus a one-shot termination hook that can run
  thread-detach notifications before the stack is released.
- Dedicated scheduler tests registered in CMake.

Implemented after the initial scheduler hooks:

- `GuestThreadTlsSchedulerAdapter64` allocates a unique guest TEB for each
  worker, initializes the self pointer and ClientId fields, creates a private
  `GuestThreadTls64`, and sets the worker GS base before it becomes runnable.
- The adapter calls `GuestThreadTls64::attach` before scheduling and
  `GuestThreadTls64::detach` at termination, using the worker's guest stack
  for TLS callback and DllMain invocation. Failed detach attempts use the
  existing forced TLS-storage cleanup path.
- Adapter shutdown explicitly detaches any remaining attached workers; it
  must be called while their guest stacks are still mapped.
- `CloseHandle` semantics were corrected at the scheduler layer: closing a
  live worker handle no longer prevents that worker from running to completion.

Still pending: a complete Windows TEB layout and primary-thread context/GS
switching. The adapter currently initializes StackBase, StackLimit, Self,
ClientId, ThreadLocalStoragePointer, and PEB pointer fields; it is not a full
native Windows TEB implementation.


## Explicit scheduler shutdown

The scheduler exposes an explicit `shutdown` operation. Owners must call it while the TLS adapter and its lifecycle callbacks are still alive. Shutdown invokes each remaining worker's termination callback while its guest stack is mapped, marks unfinished workers failed, releases worker stacks, and rejects subsequent creation or execution. The destructor remains a resource-only fallback and does not invoke callbacks, avoiding calls through callbacks whose owners may already have been destroyed.


## Initial x64 Win32 thread API surface

`registerThreadWin32Apis64` currently registers `CreateThread`, `GetExitCodeThread`, `CloseHandle`, and `ExitThread` for kernel32/kernelbase. It follows the Windows x64 argument convention (RCX/RDX/R8/R9 plus stack arguments), writes the optional thread ID, reports `STILL_ACTIVE`/exit codes, and closes worker handles. Security attributes and nonzero creation flags (including suspended creation) are deliberately rejected rather than silently mis-modeled. Scheduler current-thread notifications update the API environment so `GetCurrentThreadId` reflects the running worker.

`ExitThread` uses a dedicated non-returning dispatcher control-transfer path to the scheduler's exit sentinel. The thread API test now executes guest x64 machine code that calls the ExitThread thunk and verifies that the resulting thread exit code is preserved. Scheduler-aware wait APIs remain pending: they require explicit blocked/wake states and a non-recursive yield/resume path, rather than calling the scheduler recursively from an API handler.


## Scheduler wait primitive (2026-12-14)

The scheduler now has an explicit `blocked` worker state and
`blockThreadOn(waiterId, targetId)`. It rejects invalid handles and
self-waits, reports an already-completed target without blocking, and records
a wait dependency for a live target. When the target terminates or fails,
matching waiters transition back to `ready` and can run on a later quantum.
Scheduler shutdown also cleans up blocked workers.

This is deliberately only the scheduler state primitive. Guest
`WaitForSingleObject` is **not yet registered**: a correct guest API must
suspend the currently executing guest context at the dispatch boundary and
resume it only after the target exits, with timeout handling and correct
wait-result semantics. Calling the scheduler recursively from an API handler
is not acceptable.


## Guest wait dispatch design (2026-12-14)

The guest wait API must be implemented as a dispatcher control transfer, not as a nested scheduler invocation.

### Dispatch contract

- Add a distinct wait/yield handler registration category. A wait handler may request suspension; ordinary API handlers must retain their current synchronous return contract.
- The dispatcher validates and captures the caller return address before invoking the handler, just as it does for ordinary APIs.
- If the handler reports that the current worker was blocked, the dispatcher completes the API-call boundary by setting RIP to the captured return address and RSP to the caller's post-return value, then returns an explicit yielded outcome. The handler itself must not alter RIP/RSP.
- The yielded outcome must be distinct from instruction-budget exhaustion, normal completion, and API failure. The scheduler preserves the resulting CPU state and leaves the worker blocked; it must not mark it ready merely because the interpreter returned.
- When the dependency completes, the scheduler makes the waiter ready. Its next quantum begins at the instruction after the original API call, with the wait result already placed in RAX.

### Wait semantics rollout

1. Implement and test the dispatcher yield contract using a synthetic wait-handler test, without exposing a Win32 API yet.
2. Integrate scheduler handling for a worker that transitions from running to blocked during dispatch; verify the worker is not resumed before its target completes.
3. Add WaitForSingleObject for supported thread handles. Initially support INFINITE only; reject unsupported finite timeout values explicitly rather than pretending that instruction quanta represent elapsed milliseconds.
4. Add finite timeout support only after a monotonic guest-time source and deterministic deadline processing exist. Scheduler instruction counts are not wall-clock milliseconds and must never be used as a substitute.
5. Verify WAIT_OBJECT_0, WAIT_TIMEOUT, and WAIT_FAILED, invalid handles, self-wait, already-completed targets, and close-handle interactions.

A primary-thread wait requires a separate process-runner integration because the current scheduler owns worker contexts only. It must not be implemented by blocking the host thread inside an API callback.


## Dispatcher yield foundation (2026-12-14)

The dispatcher now supports a separate `registerYieldHandler` callback. The
callback explicitly reports whether it requests a yield; ordinary API handlers
retain their synchronous contract. On a requested yield, the dispatcher
validates the caller return address, restores the normal x64 call boundary
(RIP becomes the return address and RSP advances by eight), and reports a
distinct `apiYielded` stop reason. `run64WithApiDispatch` propagates that result
without executing the caller continuation. The scheduler preserves the worker
as blocked only when the callback has already transitioned the currently
running worker to the blocked state. A dispatcher test covers the saved
post-call context and RAX result.

This is a control-transfer foundation, not yet a guest `WaitForSingleObject`
implementation. Timeout policy, handle-to-thread validation, and an end-to-end
worker wait/wake test remain pending.


## WaitForSingleObject initial worker support (2026-12-14)

The x64 thread API registrar now exposes `WaitForSingleObject` through its own
yield-capable thunk. A worker waiting on another live worker transitions to
blocked at the dispatcher boundary; when the target terminates or fails, the
scheduler restores `WAIT_OBJECT_0` in the waiter's RAX and makes it runnable.
A target that has already completed returns immediately. Invalid handles and
self-waits return `WAIT_FAILED` with an appropriate last-error value.

The first supported timeout is `INFINITE`. Finite timeout values are explicitly
rejected with `ERROR_NOT_SUPPORTED`; instruction counts are not treated as
milliseconds. A primary-thread wait on a still-running worker is supported by the resumable primary session and process/thread coordinator described below. The coordinator parks the primary context while worker quanta run, then restores WAIT_OBJECT_0 before the primary resumes. This is intentionally a limited initial API surface, not full Win32
wait semantics.


### Real WaitForSingleObject thunk integration test (2026-12-14)

The x64 thread API test now starts a target worker and a caller worker, writes guest x64 code that loads the target handle and INFINITE timeout, calls the registered WaitForSingleObject thunk, and returns after the API resumes. The test verifies that the caller becomes blocked, the scheduler runs the target to termination, and the caller resumes and exits with WAIT_OBJECT_0 in RAX. This exercises the actual API registration, dispatcher yield path, scheduler blocking/wakeup, and guest continuation together; it replaces reliance on only the synthetic yield-handler fixture for this API path.


## Multi-worker TLS isolation integration test (2026-12-14)

The adapter test now creates two simultaneously live x64 workers with a
TLS-bearing DLL. Each worker receives a distinct TEB, TLS vector, and DLL TLS
block. The test writes different values into the two guest TLS blocks and
checks that each value remains independent. A real guest TLS callback calls
a registered API thunk; the observer verifies DLL_THREAD_ATTACH and
DLL_THREAD_DETACH execute with the corresponding worker's GS base/TEB and
the expected notification reason. Scheduler shutdown drives detach while
the worker stacks are still mapped and verifies that both TEB allocations
are released.


## Primary-thread execution boundary (2026-12-14)

The primary process thread is represented by a resumable GuestProcessExecutionSession64 and remains separate from scheduler-owned worker records. GuestThreadScheduler64 records its wait dependency independently, and worker termination/failure publishes a one-shot wake notification. The x64 WaitForSingleObject(INFINITE) handler yields at the API boundary when the primary waits on a live worker. GuestProcessThreadCoordinator64 now alternates bounded primary and worker quanta: it keeps the primary parked while the dependency is active, consumes the wake notification, writes WAIT_OBJECT_0 into the saved primary RAX, and resumes the primary session. This coordinator is deterministic and cooperative; it does not create host threads. If the primary is blocked and a scheduler quantum finds no runnable worker, the coordinator reports an explicit deadlock condition instead of silently returning an empty step. A test creates a two-worker wait cycle while primary waits on one participant and verifies that neither primary nor worker is incorrectly resumed. Coordinator shutdown now cancels the primary wait dependency and pending wake notification, invokes scheduler shutdown (including worker detach callbacks and stack release), and rejects subsequent quanta. Tests cover scheduler-level wait cancellation and coordinator shutdown while primary is parked.

### GS/TEB ownership clarification

CpuState64 carries gsBase as part of the guest architectural context. GuestProcessStartup64 initializes the primary context with the bootstrap TEB, and each worker's lifecycle attach hook sets that worker's own CpuState64::gsBase to its unique TEB. The interpreter receives and returns the full CPU state for each execution quantum. Consequently, switching between primary and worker execution must select the corresponding saved CpuState64; it must not emulate guest GS by changing the host process GS register or by using one mutable global guest GS base.

The process execution test now asserts that the primary TEB GS base survives API dispatch and process completion.

### Required implementation sequence

1. Refactor the one-shot process executor into a resumable primary execution session that owns the primary CpuState64, cumulative instruction count, and terminal/yield/failure state. Preserve the existing one-shot function as a compatibility wrapper.
2. Complete the primary wait state and coordinator integration. The scheduler records the primary target dependency and publishes a one-shot wake notification when the worker exits.
3. GuestProcessThreadCoordinator64 alternates bounded primary and worker quanta, parks the primary while blocked, and restores WAIT_OBJECT_0 before resuming it.
4. The scheduler's current-thread callback restores the API environment to the primary ID after worker quanta; GS remains in the selected CpuState64.
5. Extend end-to-end tests for nested dependency rejection and worker-waits-for-primary only if primary termination is modeled.

Do not register the primary thread as a worker merely to reuse worker wait bookkeeping. The primary session owns its CpuState64; the coordinator honors primaryThreadBlocked() and consumes the scheduler's one-shot wake notification before resuming it.


## Finite wait timeout design (2026-12-14)

Finite `WaitForSingleObject` timeouts use an explicit deterministic guest-time source. Instruction counts and host wall-clock time are not substitutes for Win32 milliseconds.

The scheduler owns a monotonic virtual millisecond counter. The runner / embedding host advances it explicitly through `advanceVirtualTime(elapsedMilliseconds)`; executing another instruction quantum does not implicitly advance time. This keeps tests reproducible and avoids coupling the scheduler to host clocks.

Worker and primary waits now record absolute deadlines derived from the current virtual time. Advancing virtual time processes expired waits and makes callers runnable with `WAIT_TIMEOUT` (258) in RAX. A target already completed when the wait is entered returns `WAIT_OBJECT_0` immediately, including for a zero timeout. For an active target and zero timeout, the result is immediately `WAIT_TIMEOUT`. Deadline addition and virtual-clock advancement saturate rather than wrapping.

Target completion observed before a time-advance operation wins with `WAIT_OBJECT_0`; otherwise the deadline processor publishes `WAIT_TIMEOUT`. The process coordinator consumes the primary wait's stored result rather than assuming every wake means object completion.

Timeout progression remains under explicit runner control. The scheduler exposes the earliest pending finite deadline through `nextWaitDeadlineMilliseconds`; when primary is parked and no worker is runnable, the coordinator reports `waitingForVirtualTime` and that deadline instead of misclassifying the state as deadlock. A genuine deadlock is reported only when no worker is runnable and no finite wait deadline can make progress. Until a production runner chooses and documents its guest-time advancement policy, finite waits are deterministic but do not pretend to measure elapsed host milliseconds.

### Per-thread Win32 LastError integration

The Win32 API environment stores LastError state by guest thread ID rather than in one process-wide slot. Each entry can bind to that thread's TEB LastErrorValue field at offset 0x68. The legacy bind overload associates the supplied slot with the environment's current thread; the thread-aware overload allows a worker slot to be registered explicitly.

The scheduler exposes a context-change callback containing the selected thread ID and that worker's saved GS base. Thread API registration uses it to select the thread ID and bind a worker TEB's GS:[0x68] slot. A zero GS base denotes the primary thread, whose bootstrap TEB slot must be bound by process startup before guest API calls. Repeated switches to an already-bound worker preserve guest writes instead of reinitializing LastErrorValue.

Tests cover independent LastError values across thread-ID switches and verify that scheduler context notifications carry each worker's GS base and restore a zero worker GS base for the primary thread.

### Transactional x64 thread API registration

Thread API installation now treats dispatcher handlers, `kernel32.dll`/`kernelbase.dll` export entries, and the executable thunk mapping as one registration transaction. If a registration step fails, only entries added by that attempt are removed; pre-existing exports/modules are preserved, and newly-created modules are removed only when empty. Dispatcher rollback removes normal, yield, and thread-exit handler state for the target thunk. The scheduler's thread-context callback is installed only after all API registrations succeed.

Focused tests cover address-checked function/ordinal removal, empty-module cleanup, and removal of each dispatcher handler kind. The allocation-failure rollback path is guarded in the registrar, although deterministic allocator-failure injection is not yet available in this test suite.

### Process coordinator virtual-clock bridge

`GuestProcessThreadCoordinator64` now exposes `advanceVirtualTime(elapsedMilliseconds)` and `virtualTimeMilliseconds()`. The production host loop can feed monotonic elapsed time through the coordinator rather than reaching into the worker scheduler directly. Due primary/worker waits are still resolved by scheduler state and observed on the next coordinator quantum. The finite-primary-wait integration test now advances time through the coordinator API. This is the first runner-facing clock seam; a top-level x64 process runtime/host loop still needs to own the monotonic clock and drive it.
