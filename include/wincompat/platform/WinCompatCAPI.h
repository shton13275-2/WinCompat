#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct wc_runtime wc_runtime;

typedef struct wc_memory_stats {
    uint64_t capacity_bytes;
    uint64_t mapped_bytes;
    uint64_t free_bytes;
    uint64_t region_count;
} wc_memory_stats;

typedef enum wc_gui_command_type {
    WC_GUI_CREATE_WINDOW = 1,
    WC_GUI_SHOW_WINDOW = 2,
    WC_GUI_DESTROY_WINDOW = 3,
    WC_GUI_SET_WINDOW_TITLE = 4,
    WC_GUI_DRAW_TEXT = 5,
    WC_GUI_FILL_RECT = 6,
    WC_GUI_STROKE_RECT = 7,
    WC_GUI_HIDE_WINDOW = 8,
    WC_GUI_CLEAR_WINDOW = 9,
    WC_GUI_SET_CURSOR = 10,
    WC_GUI_CREATE_EDIT_CONTROL = 11,
    WC_GUI_UPDATE_EDIT_CONTROL = 12
} wc_gui_command_type;

typedef enum wc_gui_input_type {
    WC_GUI_INPUT_TAP = 1,
    WC_GUI_INPUT_CLOSE = 2,
    WC_GUI_INPUT_MOUSE_MOVE = 3,
    WC_GUI_INPUT_LEFT_CLICK = 4,
    WC_GUI_INPUT_RIGHT_CLICK = 5,
    WC_GUI_INPUT_WHEEL = 6,
    WC_GUI_INPUT_CHARACTER = 7
} wc_gui_input_type;

typedef struct wc_gui_command {
    uint32_t type;
    uint64_t window_id;
    uint64_t parent_window_id;
    uint32_t style;
    int32_t x;
    int32_t y;
    int32_t width;
    int32_t height;
    uint8_t red;
    uint8_t green;
    uint8_t blue;
    uint8_t alpha;
    int32_t line_width;
    char text[1024]; /* UTF-8, null-terminated; may be truncated to fit. */
} wc_gui_command;

// For WC_GUI_INPUT_CHARACTER, x is one UTF-16 code unit and y is ignored.
// For WC_GUI_INPUT_WHEEL, y is the signed wheel delta.
typedef struct wc_gui_input {
    uint32_t type;
    uint64_t window_id;
    int32_t x;
    int32_t y;
} wc_gui_input;

typedef enum wc_runtime_result {
    WC_RUNTIME_ERROR = -1,
    WC_RUNTIME_OK = 0,
    WC_RUNTIME_YIELDED = 1,
    WC_RUNTIME_COMPLETED = 2
} wc_runtime_result;

// Creates and initializes one isolated WinCompat x64 process runtime.
// The returned handle owns its guest memory and virtual filesystem.
wc_runtime* wc_runtime_create(char* error_buffer, size_t error_buffer_size);

// Loads a PE32+ executable from memory. The path is a guest-visible Windows
// path (for example, C:/app/program.exe), not a host filesystem path.
int wc_runtime_load_executable(
    wc_runtime* runtime,
    const uint8_t* image_bytes,
    size_t image_size,
    const char* guest_path);

// Loads an executable and parses command_line_arguments using Windows CRT
// quoting rules. The executable path is supplied separately and becomes argv[0].
int wc_runtime_load_executable_with_arguments(
    wc_runtime* runtime,
    const uint8_t* image_bytes,
    size_t image_size,
    const char* guest_path,
    const char* command_line_arguments);

// Adds a file to the guest virtual filesystem. Parent directories are created
// as needed. This is used to provide imported DLL dependencies before loading
// the executable. The path is guest-visible and never maps to a host path.
int wc_runtime_add_file(
    wc_runtime* runtime,
    const uint8_t* file_bytes,
    size_t file_size,
    const char* guest_path);

// Executes at most instruction_budget guest instructions. Returns
// WC_RUNTIME_YIELDED while more execution is available, COMPLETED on normal
// process exit, or ERROR. A guest waiting in GetMessageW yields here; after
// native input is posted, a later call resumes that same message retrieval.
// exit_code is written on completion when non-null.
int wc_runtime_run_quantum(
    wc_runtime* runtime,
    uint64_t instruction_budget,
    uint64_t* exit_code);

// Advances the guest scheduler's virtual clock so finite thread waits can
// expire while the host is yielding execution between quanta.
int wc_runtime_advance_virtual_time(
    wc_runtime* runtime,
    uint64_t elapsed_milliseconds);

// Returns a snapshot of the guest address-space allocation counters.
int wc_runtime_get_memory_stats(const wc_runtime* runtime, wc_memory_stats* stats);

// Retrieves the next guest-to-native GUI command. Returns 1 when a command
// was written, 0 when the queue is empty, or WC_RUNTIME_ERROR on invalid input.
int wc_runtime_poll_gui_command(wc_runtime* runtime, wc_gui_command* command);

// Queues native UI input for the guest-side window/message implementation.
// Returns WC_RUNTIME_OK when accepted, or WC_RUNTIME_ERROR when invalid/full.
int wc_runtime_post_gui_input(wc_runtime* runtime, const wc_gui_input* input);

// Explicitly tears down the guest process and releases its mappings.
int wc_runtime_shutdown(wc_runtime* runtime);

// Returns a runtime-owned error string, or an empty string when no error
// has occurred. The pointer remains valid until the next call on this handle.
const char* wc_runtime_last_error(const wc_runtime* runtime);

// Releases the host-side handle. Attempts guest shutdown first.
void wc_runtime_destroy(wc_runtime* runtime);

#ifdef __cplusplus
}
#endif
