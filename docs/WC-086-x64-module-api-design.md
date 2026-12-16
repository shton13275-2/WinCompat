# WC-086: x64 module-query APIs

## Goal

Expose the already-loaded PE32+ module set to guest applications through a
small, bounded x64 kernel32/kernelbase module API surface. This is a query-only
milestone; it must not pretend that dynamic DLL loading is initialized when it
is not.

## Implemented surface

- The x64 process runtime registers `GetModuleHandleA/W`, `GetProcAddress`,
  and `GetModuleFileNameA/W` through both `kernel32.dll` and `kernelbase.dll`.
- `GuestModuleManager64` maps PE32+ DLLs, resolves imports/forwarders, tracks
  dependency edges, and publishes dynamic module changes to the PEB loader lists.
- `GuestLoadedModuleInfo64` retains image base, entry point, image size, and
  validated TLS metadata.
- Startup already runs TLS callbacks and DllMain in dependency-first order.
- These APIs query modules loaded during process initialization; guest-driven
  `LoadLibrary`/`FreeLibrary` are not exposed yet.
- The x86 module API implementation is not directly reusable because its ABI,
  memory model, dispatcher, and guest string handling are 32-bit.
- Dynamic loading from guest code is not safe to expose as success yet:
  the x64 manager maps a module but does not automatically allocate/update
  static TLS for every live thread or issue process/thread attach notifications.

## Supported query contract

1. `GetModuleHandleA` and `GetModuleHandleW`
   - A null module name returns the primary executable handle only when the
     process runtime can provide it explicitly; otherwise return NULL with a
     documented error.
   - Match module base names case-insensitively.
   - Return the mapped image base for a loaded DLL.
   - Return the registered API thunk base for kernel32/kernelbase aliases.
2. `GetProcAddress`
   - Accept an ASCII name pointer or a 16-bit ordinal resource value.
   - Resolve against the module name associated with the supplied handle.
   - Return only addresses registered for that module; do not synthesize
     executable addresses.
   - Reject null/invalid pointers and unknown handles without reading outside
     guest memory.
3. All failure paths set LastError and return NULL.
4. Register aliases in kernel32.dll and kernelbase.dll transactionally. If
   thunk mapping, dispatcher registration, or registry publication fails,
   roll back all changes.
5. Keep API thunk ranges separate from the nine core API thunk slots and
   validate alignment, overflow, overlap, and pre-existing mappings.

## Deferred APIs and behavior

- `LoadLibraryA/W` and `FreeLibrary`: require dynamic process attach/detach,
  reference ownership, dependency rollback, and safe loader re-entry policy.
- `GetModuleHandleExA/W`: reference and pin semantics are not modeled.
- Loader lock and recursive LoadLibrary calls from DllMain.
- Updating static TLS vectors for every existing thread after a dynamic load.
- Full Windows search-path, activation-context, side-by-side, and KnownDLL rules.

## Test plan

- Resolve loaded DLL handles by full path and case-insensitive base name.
- Resolve kernel32/kernelbase aliases consistently.
- Resolve named and ordinal exports from a loaded DLL.
- Reject data exports as callable function pointers only if the API contract
  explicitly requests executable-only lookup; otherwise preserve the export
  address and its executable metadata.
- Reject unknown handles, missing names/ordinals, null pointers, unterminated
  strings, and unreadable guest memory.
- Verify LastError values and NULL return values.
- Inject registration failures at each publication step and verify that
  dispatcher, registry, and memory mappings are restored.
- Verify the new thunk range does not overlap core or thread API thunks.

## Acceptance

No guest-driven dynamic LoadLibrary compatibility claim is made by this
milestone. The existing focused module API tests cover the query-only surface;
the test suite and CI matrix must be run separately before treating it as
verified.
