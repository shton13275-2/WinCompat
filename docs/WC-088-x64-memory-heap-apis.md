# WC-088: bounded x64 virtual memory and process heap APIs

## Goal

Expose the minimum virtual-memory and process-heap operations commonly
imported by PE32+ executables through the x64 process runtime.

## Implemented API surface

The x64 runtime registers these APIs under both `kernel32.dll` and
`kernelbase.dll`:

- `VirtualAlloc`, `VirtualFree`, and `VirtualProtect`
- `GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapSize`,
  `HeapValidate`, and `HeapFree`

The runtime maps a bounded process-heap anchor and publishes it at
`PEB.ProcessHeap`. Allocations use the guest `Memory64` address space and are
released during process shutdown. `VirtualQuery` reports tracked reservation
state, original allocation protection, current protection, and `MEM_PRIVATE`
for these allocations.

## Limits

- Reservations are page-backed mappings. `VirtualAlloc` commits one complete
  reservation; `VirtualFree` decommits or releases one complete reservation;
  `VirtualProtect` changes protection on one complete tracked allocation.
- `HeapAlloc` uses page-backed blocks rather than a coalescing heap. `HeapSize`
  reports the page-rounded block size.
- Heap flags are limited to `HEAP_ZERO_MEMORY` and `HEAP_NO_SERIALIZE`.
- Protection values are limited to `PAGE_NOACCESS`, `PAGE_READONLY`,
  `PAGE_READWRITE`, `PAGE_EXECUTE`, `PAGE_EXECUTE_READ`, and
  `PAGE_EXECUTE_READWRITE`.
- Partial-range commit/decommit/protection, guard pages, write-copy pages,
  `HeapCreate`/`HeapDestroy`, and the broader Local/Global allocation APIs are
  not implemented.

The guest address space remains capacity-bounded. This API family does not
make arbitrary Windows applications compatible by itself.
