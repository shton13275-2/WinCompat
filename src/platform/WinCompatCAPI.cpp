#include "wincompat/platform/WinCompatCAPI.h"
#include "wincompat/platform/GuiBridge.hpp"

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/runtime/GuestProcessRuntime64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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

std::size_t utf8PrefixLength(std::string_view text,
                             std::size_t maximumBytes) noexcept {
    auto length = std::min(text.size(), maximumBytes);
    if (length == text.size()) return length;
    if (length == 0U) return 0U;
    auto start = length - 1U;
    while (start > 0U &&
           (static_cast<std::uint8_t>(text[start]) & 0xc0U) == 0x80U) {
        --start;
    }
    const auto lead = static_cast<std::uint8_t>(text[start]);
    const std::size_t codePointLength = lead < 0x80U ? 1U
        : (lead & 0xe0U) == 0xc0U ? 2U
        : (lead & 0xf0U) == 0xe0U ? 3U
        : (lead & 0xf8U) == 0xf0U ? 4U : 1U;
    return start + codePointLength <= length ? length : start;
}

bool parseGuestCommandLine(std::string_view commandLine,
                           std::vector<std::string>& arguments) {
    arguments.clear();
    std::size_t cursor = 0U;
    while (cursor < commandLine.size()) {
        while (cursor < commandLine.size() &&
               (commandLine[cursor] == ' ' || commandLine[cursor] == '\t' ||
                commandLine[cursor] == '\r' || commandLine[cursor] == '\n')) {
            ++cursor;
        }
        if (cursor == commandLine.size()) break;

        std::string value;
        bool quoted = false;
        bool started = false;
        while (cursor < commandLine.size()) {
            std::size_t backslashes = 0U;
            while (cursor < commandLine.size() && commandLine[cursor] == '\\') {
                ++backslashes;
                ++cursor;
            }

            if (cursor < commandLine.size() && commandLine[cursor] == '"') {
                value.append(backslashes / 2U, '\\');
                if ((backslashes & 1U) != 0U) {
                    value.push_back('"');
                    ++cursor;
                } else {
                    ++cursor;
                    if (quoted && cursor < commandLine.size() &&
                        commandLine[cursor] == '"') {
                        value.push_back('"');
                        ++cursor;
                    } else {
                        quoted = !quoted;
                    }
                }
                started = true;
                continue;
            }

            value.append(backslashes, '\\');
            if (cursor == commandLine.size() ||
                (!quoted && (commandLine[cursor] == ' ' ||
                             commandLine[cursor] == '\t' ||
                             commandLine[cursor] == '\r' ||
                             commandLine[cursor] == '\n'))) {
                break;
            }
            value.push_back(commandLine[cursor++]);
            started = true;
        }
        if (started) {
            if (arguments.size() >= 4096U) return false;
            arguments.push_back(std::move(value));
        }
        while (cursor < commandLine.size() &&
               (commandLine[cursor] == ' ' || commandLine[cursor] == '\t' ||
                commandLine[cursor] == '\r' || commandLine[cursor] == '\n')) {
            ++cursor;
        }
    }
    return true;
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
    return wc_runtime_load_executable_with_arguments(
        runtime, image_bytes, image_size, guest_path, "");
}

extern "C" int wc_runtime_load_executable_with_arguments(
    wc_runtime* runtime,
    const uint8_t* image_bytes,
    size_t image_size,
    const char* guest_path,
    const char* command_line_arguments) {
    if (runtime == nullptr || image_bytes == nullptr || image_size == 0U ||
        guest_path == nullptr || guest_path[0] == 0) {
        return WC_RUNTIME_ERROR;
    }
    try {
        std::vector<std::string> arguments;
        if (!parseGuestCommandLine(
                command_line_arguments == nullptr
                    ? std::string_view{} : std::string_view(command_line_arguments),
                arguments)) {
            runtime->lastError = "The command line contains too many arguments";
            return WC_RUNTIME_ERROR;
        }
        runtime->hasExitCode = false;
        runtime->exitCode = 0U;
        const auto image = std::span<const std::uint8_t>(image_bytes, image_size);
        const auto result = runtime->process.loadProcess(
            image, guest_path, arguments);
        runtime->lastError = result.error;
        return result.success ? WC_RUNTIME_OK : WC_RUNTIME_ERROR;
    } catch (...) {
        runtime->lastError = "Unexpected error while loading the PE32+ executable";
        return WC_RUNTIME_ERROR;
    }
}

namespace {
bool ensureGuestParentDirectories(
    wincompat::runtime::VirtualFileSystem& fileSystem,
    std::string_view guestPath,
    std::uint32_t& error) noexcept {
    const auto lastSeparator = guestPath.find_last_of("/\\");
    if (lastSeparator == std::string_view::npos) {
        error = 0U;
        return true;
    }
    const auto parent = guestPath.substr(0U, lastSeparator);
    for (std::size_t index = 0U; index <= parent.size(); ++index) {
        if (index != parent.size() && parent[index] != '/' && parent[index] != '\\') {
            continue;
        }
        const auto directory = parent.substr(0U, index);
        if (directory.empty() || directory == "/" ||
            (directory.size() == 2U && directory[1] == ':')) {
            continue;
        }
        if (fileSystem.createDirectory(directory, error)) {
            continue;
        }
        if (error != wincompat::runtime::kErrorAlreadyExists) {
            return false;
        }
        std::uint32_t attributes = 0U;
        if (!fileSystem.getFileAttributes(directory, attributes, error) ||
            (attributes & wincompat::runtime::kFileAttributeDirectory) == 0U) {
            return false;
        }
    }
    error = 0U;
    return true;
}
}

extern "C" int wc_runtime_add_file(
    wc_runtime* runtime,
    const uint8_t* file_bytes,
    size_t file_size,
    const char* guest_path) {
    if (runtime == nullptr || guest_path == nullptr || guest_path[0] == '\0' ||
        (file_bytes == nullptr && file_size != 0U) ||
        file_size > std::numeric_limits<std::uint32_t>::max()) {
        return WC_RUNTIME_ERROR;
    }
    if (runtime->process.state() != wincompat::runtime::GuestProcessRuntimeState64::initialized) {
        runtime->lastError = "Guest files must be added before loading the executable";
        return WC_RUNTIME_ERROR;
    }
    try {
        std::uint32_t error = 0U;
        if (!ensureGuestParentDirectories(runtime->fileSystem, guest_path, error)) {
            runtime->lastError = "Could not create guest file directory (Win32 error " +
                std::to_string(error) + ")";
            return WC_RUNTIME_ERROR;
        }

        std::uint32_t handle = wincompat::runtime::kInvalidFileHandle;
        if (!runtime->fileSystem.createFile(
                guest_path,
                wincompat::runtime::kGenericWrite,
                wincompat::runtime::kFileShareRead,
                wincompat::runtime::kCreateNew,
                handle,
                error)) {
            runtime->lastError = "Could not create guest file (Win32 error " +
                std::to_string(error) + ")";
            return WC_RUNTIME_ERROR;
        }

        std::uint32_t bytesWritten = 0U;
        const auto bytes = std::span<const std::uint8_t>(file_bytes, file_size);
        const bool writeSucceeded = runtime->fileSystem.writeFile(
            handle, bytes, bytesWritten, error) &&
            bytesWritten == file_size;
        std::uint32_t closeError = 0U;
        const bool closeSucceeded = runtime->fileSystem.closeHandle(handle, closeError);
        if (!writeSucceeded || !closeSucceeded) {
            std::uint32_t ignoredError = 0U;
            static_cast<void>(runtime->fileSystem.deleteFile(guest_path, ignoredError));
            const auto failure = !writeSucceeded ? error : closeError;
            runtime->lastError = "Could not write guest file (Win32 error " +
                std::to_string(failure) + ")";
            return WC_RUNTIME_ERROR;
        }
        runtime->lastError.clear();
        return WC_RUNTIME_OK;
    } catch (...) {
        runtime->lastError = "Unexpected error while adding a guest file";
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

extern "C" int wc_runtime_advance_virtual_time(
    wc_runtime* runtime,
    uint64_t elapsed_milliseconds) {
    if (runtime == nullptr) return WC_RUNTIME_ERROR;
    try {
        if (!runtime->process.advanceVirtualTime(elapsed_milliseconds)) {
            runtime->lastError = "The WinCompat process has no active virtual clock";
            return WC_RUNTIME_ERROR;
        }
        runtime->lastError.clear();
        return WC_RUNTIME_OK;
    } catch (...) {
        try {
            runtime->lastError = "Unexpected error while advancing guest virtual time";
        } catch (...) {}
        return WC_RUNTIME_ERROR;
    }
}

extern "C" int wc_runtime_get_memory_stats(
    const wc_runtime* runtime,
    wc_memory_stats* stats) {
    if (runtime == nullptr || stats == nullptr) return WC_RUNTIME_ERROR;
    const auto capacity = runtime->memory.capacityBytes();
    const auto mapped = runtime->memory.mappedBytes();
    stats->capacity_bytes = static_cast<std::uint64_t>(capacity);
    stats->mapped_bytes = static_cast<std::uint64_t>(mapped);
    stats->free_bytes = static_cast<std::uint64_t>(capacity - mapped);
    stats->region_count = static_cast<std::uint64_t>(runtime->memory.regionCount());
    return WC_RUNTIME_OK;
}

extern "C" int wc_runtime_poll_gui_command(
    wc_runtime* runtime,
    wc_gui_command* command) {
    if (runtime == nullptr || command == nullptr) {
        return WC_RUNTIME_ERROR;
    }
    wincompat::platform::GuiCommand queued{};
    if (!runtime->process.guiBridge().poll(queued)) {
        return 0;
    }
    *command = {};
    command->type = static_cast<std::uint32_t>(queued.type);
    command->window_id = queued.windowId;
    command->parent_window_id = queued.parentWindowId;
    command->style = queued.style;
    command->x = queued.x;
    command->y = queued.y;
    command->width = queued.width;
    command->height = queued.height;
    command->red = queued.red;
    command->green = queued.green;
    command->blue = queued.blue;
    command->alpha = queued.alpha;
    command->line_width = queued.lineWidth;
    const auto count = utf8PrefixLength(
        queued.text, sizeof(command->text) - 1U);
    if (count != 0U) {
        std::memcpy(command->text, queued.text.data(), count);
    }
    command->text[count] = '\0';
    return 1;
}

extern "C" int wc_runtime_post_gui_input(
    wc_runtime* runtime,
    const wc_gui_input* input) {
    if (runtime == nullptr || input == nullptr ||
        (input->type < static_cast<std::uint32_t>(
            wincompat::platform::GuiInputType::tap) ||
         input->type > static_cast<std::uint32_t>(
            wincompat::platform::GuiInputType::character) ||
         (input->type == static_cast<std::uint32_t>(
            wincompat::platform::GuiInputType::character) &&
          (input->x < 0 || input->x > 0xffff)))) {
        return WC_RUNTIME_ERROR;
    }
    const wincompat::platform::GuiInput queued{
        static_cast<wincompat::platform::GuiInputType>(input->type),
        input->window_id,
        input->x,
        input->y
    };
    try {
        const auto posted = runtime->process.guiBridge().postInput(queued);
        if (posted) runtime->lastError.clear();
        else runtime->lastError = "The guest GUI input queue is full";
        return posted ? WC_RUNTIME_OK : WC_RUNTIME_ERROR;
    } catch (...) {
        try {
            runtime->lastError = "Could not queue guest GUI input";
        } catch (...) {}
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
