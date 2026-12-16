#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct wc_runtime wc_runtime;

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
// process exit, or ERROR. exit_code is written on completion when non-null.
int wc_runtime_run_quantum(
    wc_runtime* runtime,
    uint64_t instruction_budget,
    uint64_t* exit_code);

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
