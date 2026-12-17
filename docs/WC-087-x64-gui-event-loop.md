# WC-087: x64 GUI event loop and native drawing bridge

## Goal

Connect guest Win32 windows to the existing native GUI command/input bridge.
This is an initial desktop GUI milestone for PE32+ programs, not a claim of
general Windows desktop compatibility.

## Implemented surface

- `user32.dll`: `RegisterClassExW`, `CreateWindowExW`, `ShowWindow`,
  `SetWindowTextW`, `DestroyWindow`, `GetMessageW`, `PeekMessageW`,
  `DispatchMessageW`, `TranslateMessage`, `PostQuitMessage`,
  `DefWindowProcW`, `IsWindow`, `GetClientRect`, `GetWindowRect`,
  `PostMessageW`, `UpdateWindow`, `GetDC`, `ReleaseDC`, `BeginPaint`,
  `EndPaint`, `FillRect`, `InvalidateRect`, and `GetWindowTextW`.
- `gdi32.dll`: `TextOutW`, `Rectangle`, `CreateSolidBrush`, `DeleteObject`,
  and `SetTextColor`.
- The iOS SwiftUI host polls GUI commands while the guest runs, draws text and
  rectangles with guest RGB colors, clears paint contents at `BeginPaint`, and
  applies window create/show/hide/title/destroy updates. Guest client areas
  scale to fit the preview while the iOS title bar keeps a touch-sized close
  target. Windows can be opened full screen and are raised when tapped.
- The cursor stays visible and follows one-finger swipes anywhere in the guest
  display. One-finger taps become left clicks; two-finger taps become right
  clicks; two-finger vertical swipes become wheel input. The close affordance
  posts `WM_CLOSE`. Execution can run continuously in bounded
  10,000-instruction quanta or advance one quantum at a time.
- `CreateWindowExW` models built-in child `EDIT` windows. The iOS host draws
  their bounds and current text, routes taps to the child HWND, and opens the
  native keyboard only for a visible edit control. Submitted UTF-16 characters
  arrive as `WM_CHAR`; edits update the displayed value and post `EN_CHANGE` to
  the parent. `SetWindowTextW` and `GetWindowTextW` access the modeled value.
- Native pointer, wheel, and close events enter a bounded guest message queue.
  `GetMessageW` preserves its call frame when the queue is empty and resumes
  the same API call on a later host quantum. `PeekMessageW` remains
  nonblocking.
- `DispatchMessageW` runs the guest window procedure through the bounded x64
  executor, with a temporary guest stack and the active process API dispatcher.
- Text and rectangle operations publish commands through `GuiBridge`; window
  show and hide operations also use the bridge.

## Current limits

- This implementation is x64-only. It does not add GUI APIs to the x86
  process runtime.
- Text entry sends `WM_CHAR` directly. Virtual-key down/up events, keyboard
  modifiers, and hardware-keyboard input are not implemented;
  `TranslateMessage` still returns false.
- `MSG` point/time fields are zero. Mouse coordinates are client coordinates;
  wheel coordinates are not carried by the current C API input payload.
- Only basic single-line `EDIT` child controls are modeled. Text is appended at
  the end; caret placement, selection, replacement editing, multiline behavior,
  other built-in controls, and general child-window behavior are not modeled.
- Menus, capture, dialogs, keyboard accelerators, and most window styles are
  not modeled.
- Paint invalidation is a single per-window dirty flag. `PAINTSTRUCT` and the
  drawing calls are only the subset needed for initial text and rectangle
  rendering; GDI clipping, fonts, pens, regions, and device-independent
  drawing are not implemented.
- The iOS host displays at most 16 windows and retains at most 2,048 drawing
  commands per window. Wheel input carries a
  delta but no screen position, so `WM_MOUSEWHEEL` coordinates remain zero.
  This preview does not implement native OS windows or the full Win32 paint
  model.
- A guest callback that exceeds the bounded instruction budget or calls a
  blocking message API fails that callback. The current callback stack is
  temporary and does not support retaining stack pointers after return.

## Follow-up priorities

1. Add virtual-key events and complete the `TranslateMessage` path.
2. Improve creation/destruction message ordering and child-window filtering.
3. Add the common GDI brush/pen/font and paint APIs needed by real applications.
4. Add x86 GUI API registration only after its process runtime has a matching
   native bridge and callback execution path.

## API layout

All GUI APIs occupy the process-owned range beginning at
`GuestProcessRuntimeOptions64::guiThunkBase`. The first 22 slots are registered
under `user32.dll`, the next 5 under `gdi32.dll`, and the final 3 under
`user32.dll`. The range is installed and rolled back as one transaction, then
removed during process shutdown.
