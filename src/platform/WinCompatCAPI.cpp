#include "wincompat/platform/WinCompatCAPI.h"

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/runtime/GuestProcessRuntime64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <algorithm>
#include <cstring>
#include <memory>
#include <new>
#include <span>
#include <string>

struct wc_runtime {
    wincompat::cpu::Memory64 memory;
    wincompat::runtime::VirtualFileSystem fileSystem;
    wincompat::runtime::GuestProcessRuntime64 process;
    std::string lastError;
    std::uint64_t exitCode{0U};
    bool hasExitCode{false};

    wc_runtime()
        : memory(64U * 1024U * 1024U),
          fileSystem(16U * 1024U * 1024U),
          process(memory, fileSystem) {}
};

namespace {
void copyError(const std::string& error, char* destination, size_t capacity) noexcept {
    if (destination == nullptr || capacity == 0U) return;
    const auto count = std::min(error.size(), capacity - 1U);
    if (count != 0U) std::memcpy(destination, error.data(), count);
    destination[count] = '\0';
}
}

extern "C" wc_runtime* wc_runtime_create(char* error_buffer, size_t error_buffer_size) {
    try {
        auto runtime = std::make_unique<wc_runtime>();
        if (!runtime->process.initialize()) {
            runtime->lastError = runtime->process.error();
            copyError(runtime->lastError, error_buffer, error_buffer_size);
            return nullptr;
        }
        copyError({}, error_buffer, error_buffer_size);
        return runtime.release();
    } catch (...) {
        copyError("Could not allocate the WinCompat runtime", error_buffer, error_buffer_size);
        return nullptr;
    }
}

extern "C" int wc_runtime_load_executable(
    wc_runtime* runtime,
    const uint8_t* image_bytes,
    size_t image_size,
    const char* guest_path) {
    if (runtime == nullptr || image_bytes == nullptr || image_size == 0U ||
        guest_path == nullptr || guest_path[0] == '\0') {
        return WC_RUNTIME_ERROR;
    }
    try {
        runtime->hasExitCode = false;
        runtime->exitCode = 0U;
        const auto image = std::span<const std::uint8_t>(image_bytes, image_size);
        const auto result = runtime->process.loadProcess(image, guest_path);
        runtime->lastError = result.error;
        return result.success ? WC_RUNTIME_OK : WC_RUNTIME_ERROR;
    } catch (...) {
        runtime->lastError = "Unexpected error while loading the PE32+ executable";
        return WC_RUNTIME_ERROR;
    }
}

extern "C" int wc_runtime_run_quantum(
    wc_runtime* runtime,
    uint64_t instruction_budget,
    uint64_t* exit_code) {
    if (runtime == nullptr || instruction_budget == 0U) return WC_RUNTIME_ERROR;
    try {
        const auto state = runtime->process.state();
        if (state == wincompat::runtime::GuestProcessRuntimeState64::completed) {
            if (exit_code != nullptr && runtime->hasExitCode) {
                *exit_code = runtime->exitCode;
            }
            runtime->lastError.clear();
            return WC_RUNTIME_COMPLETED;
        }
        if (state != wincompat::runtime::GuestProcessRuntimeState64::running) {
            runtime->lastError = runtime->process.error().empty()
                ? "The WinCompat process is not running" : runtime->process.error();
            return WC_RUNTIME_ERROR;
        }
        const auto step = runtime->process.runNextQuantum(instruction_budget);
        if (!step.error.empty() ||
            step.primary.state == wincompat::runtime::GuestProcessExecutionState64::failed) {
            runtime->lastError = !step.error.empty() ? step.error : step.primary.error;
            return WC_RUNTIME_ERROR;
        }
        if (step.primary.state == wincompat::runtime::GuestProcessExecutionState64::completed) {
            runtime->exitCode = step.primary.exitCode;
            runtime->hasExitCode = true;
            if (exit_code != nullptr) *exit_code = runtime->exitCode;
            runtime->lastError.clear();
            return WC_RUNTIME_COMPLETED;
        }
        runtime->lastError.clear();
        return WC_RUNTIME_YIELDED;
    } catch (...) {
        runtime->lastError = "Unexpected error while executing the guest process";
        return WC_RUNTIME_ERROR;
    }
}

extern "C" int wc_runtime_shutdown(wc_runtime* runtime) {
    if (runtime == nullptr) return WC_RUNTIME_ERROR;
    try {
        const auto result = runtime->process.shutdown(true);
        runtime->lastError = result.error;
        return result.success ? WC_RUNTIME_OK : WC_RUNTIME_ERROR;
    } catch (...) {
        runtime->lastError = "Unexpected error while shutting down the guest process";
        return WC_RUNTIME_ERROR;
    }
}

extern "C" const char* wc_runtime_last_error(const wc_runtime* runtime) {
    return runtime == nullptr ? "Invalid WinCompat runtime handle" : runtime->lastError.c_str();
}

extern "C" void wc_runtime_destroy(wc_runtime* runtime) {
    if (runtime == nullptr) return;
    if (runtime->process.state() != wincompat::runtime::GuestProcessRuntimeState64::released) {
        static_cast<void>(wc_runtime_shutdown(runtime));
    }
    delete runtime;
}
