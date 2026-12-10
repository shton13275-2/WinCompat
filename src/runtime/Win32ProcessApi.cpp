#include "wincompat/runtime/Win32ProcessApi.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState32;
using cpu::Memory32;
using cpu::MemoryPermissions;
using cpu::Register32;
using cpu::Stack32;

constexpr std::uint32_t kThunkStride = 16U;
constexpr std::uint32_t kThunkBytes =
    static_cast<std::uint32_t>(kProcessWin32ApiCount) * kThunkStride;

void setEax(CpuState32& state, std::uint32_t value) noexcept {
    state.registers[static_cast<std::size_t>(Register32::eax)] = value;
}

bool readArgument(const Memory32& memory,
                  const Stack32& stack,
                  std::size_t index,
                  std::uint32_t& value) noexcept {
    const auto address = static_cast<std::uint64_t>(stack.stackPointer()) +
        4ULL + static_cast<std::uint64_t>(index) * 4ULL;
    return address <= std::numeric_limits<std::uint32_t>::max() &&
        memory.read32(static_cast<std::uint32_t>(address), value);
}

struct Definition {
    const char* name;
    std::uint32_t cleanup;
    GuestApiHandler handler;
    bool terminatesProcess{false};
};

} // namespace

GuestProcessManager32::GuestProcessManager32(std::uint32_t processId) noexcept
    : processId_(processId == 0U ? 1U : processId) {}

std::uint32_t GuestProcessManager32::processId() const noexcept {
    return processId_;
}

std::uint32_t GuestProcessManager32::allocateHandle() noexcept {
    constexpr std::uint32_t kMaximumAttempts = 1024U;
    for (std::uint32_t attempt = 0U; attempt < kMaximumAttempts; ++attempt) {
        auto candidate = nextHandle_++;
        if (nextHandle_ == 0xFFFFFFFFU || nextHandle_ < kFirstProcessHandle) {
            nextHandle_ = kFirstProcessHandle;
        }
        if (candidate != 0U &&
            candidate != kCurrentProcessPseudoHandle &&
            handles_.find(candidate) == handles_.end()) {
            return candidate;
        }
    }
    return 0U;
}

bool GuestProcessManager32::openProcess(
    std::uint32_t desiredAccess,
    bool inheritHandle,
    std::uint32_t processId,
    std::uint32_t& processHandle,
    std::uint32_t& error) noexcept {
    processHandle = 0U;
    error = 0U;
    static_cast<void>(inheritHandle);
    if (processId == 0U || processId != processId_) {
        error = kProcessErrorInvalidParameter;
        return false;
    }
    if ((desiredAccess & ~kAllowedAccess) != 0U) {
        error = kProcessErrorAccessDenied;
        return false;
    }
    const auto candidate = allocateHandle();
    if (candidate == 0U) {
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }
    try {
        handles_.emplace(candidate, ProcessHandle{desiredAccess});
    } catch (...) {
        error = 8U;
        return false;
    }
    processHandle = candidate;
    return true;
}

bool GuestProcessManager32::hasAccess(
    std::uint32_t processHandle,
    std::uint32_t requiredAccess,
    std::uint32_t& error) const noexcept {
    error = 0U;
    if (processHandle == kCurrentProcessPseudoHandle) {
        return true;
    }
    const auto handle = handles_.find(processHandle);
    if (handle == handles_.end()) {
        error = kProcessErrorInvalidHandle;
        return false;
    }
    if ((handle->second.access & requiredAccess) == requiredAccess) {
        return true;
    }
    error = kProcessErrorAccessDenied;
    return false;
}

bool GuestProcessManager32::getProcessId(
    std::uint32_t processHandle,
    std::uint32_t& processId,
    std::uint32_t& error) const noexcept {
    processId = 0U;
    if (!hasAccess(processHandle, kProcessAccessQueryLimitedInformation, error) &&
        !hasAccess(processHandle, kProcessAccessQueryInformation, error)) {
        return false;
    }
    processId = processId_;
    return true;
}

bool GuestProcessManager32::getExitCode(
    std::uint32_t processHandle,
    std::uint32_t& exitCode,
    std::uint32_t& error) const noexcept {
    exitCode = 0U;
    if (processHandle == kCurrentProcessPseudoHandle) {
        exitCode = exitCode_;
        return true;
    }
    if (!hasAccess(processHandle, kProcessAccessQueryInformation, error) &&
        !hasAccess(processHandle, kProcessAccessQueryLimitedInformation, error)) {
        return false;
    }
    exitCode = exitCode_;
    return true;
}

bool GuestProcessManager32::terminateProcess(
    std::uint32_t processHandle,
    std::uint32_t exitCode,
    std::uint32_t& error) noexcept {
    if (!hasAccess(processHandle, kProcessAccessTerminate, error)) {
        return false;
    }
    exitCode_ = exitCode;
    terminationRequested_ = true;
    return true;
}

bool GuestProcessManager32::closeHandle(
    std::uint32_t processHandle,
    std::uint32_t& error) noexcept {
    error = 0U;
    if (processHandle == kCurrentProcessPseudoHandle) {
        error = kProcessErrorInvalidHandle;
        return false;
    }
    const auto handle = handles_.find(processHandle);
    if (handle == handles_.end()) {
        error = kProcessErrorInvalidHandle;
        return false;
    }
    handles_.erase(handle);
    return true;
}

bool GuestProcessManager32::isProcessHandle(
    std::uint32_t processHandle) const noexcept {
    return processHandle == kCurrentProcessPseudoHandle ||
        handles_.find(processHandle) != handles_.end();
}

bool GuestProcessManager32::terminationRequested() const noexcept {
    return terminationRequested_;
}

std::uint32_t GuestProcessManager32::exitCode() const noexcept {
    return exitCode_;
}

std::size_t GuestProcessManager32::openHandleCount() const noexcept {
    return handles_.size();
}

Win32ApiInstallResult registerProcessWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestProcessManager32& processManager,
    std::uint32_t thunkBase) {
    Win32ApiInstallResult result{};
    result.thunkBase = thunkBase;
    if ((thunkBase % kThunkStride) != 0U ||
        static_cast<std::uint64_t>(thunkBase) + kThunkBytes >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        result.error = "Process API thunk range is invalid or misaligned";
        return result;
    }

    constexpr std::array<const char*, kProcessWin32ApiCount> names{
        "GetCurrentProcess", "OpenProcess", "GetProcessId",
        "GetExitCodeProcess", "TerminateProcess", "ExitProcess"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            result.error = "A process API thunk address is already registered";
            return result;
        }
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        if (registry.resolve("kernel32.dll", symbol).status ==
                ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status ==
                ApiLookupStatus::found) {
            result.error = "A process API name is already registered";
            return result;
        }
    }

    if (!memory.map(
            thunkBase, kThunkBytes,
            MemoryPermissions{true, true, false})) {
        result.error = "Could not map process API thunk slots";
        return result;
    }
    std::vector<std::uint8_t> thunkBytes(kThunkBytes, 0x90U);
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto offset = index * static_cast<std::size_t>(kThunkStride);
        thunkBytes[offset] = 0x0FU;
        thunkBytes[offset + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, thunkBytes) ||
        !memory.protect(
            thunkBase, kThunkBytes, MemoryPermissions{true, false, true})) {
        static_cast<void>(memory.unmap(thunkBase, kThunkBytes));
        result.error = "Could not initialize process API thunks";
        return result;
    }

    const auto getCurrentProcess = [](
        CpuState32& state, Memory32&, const Stack32&) {
        setEax(state, kCurrentProcessPseudoHandle);
        return true;
    };

    const auto openProcess = [&processManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t desiredAccess = 0U;
        std::uint32_t inheritHandle = 0U;
        std::uint32_t processId = 0U;
        if (!readArgument(guestMemory, stack, 0U, desiredAccess) ||
            !readArgument(guestMemory, stack, 1U, inheritHandle) ||
            !readArgument(guestMemory, stack, 2U, processId) ||
            inheritHandle > 1U) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t handle = 0U;
        std::uint32_t error = 0U;
        if (!processManager.openProcess(
                desiredAccess, inheritHandle != 0U, processId, handle, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, handle);
        return true;
    };

    const auto getProcessId = [&processManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t processId = 0U;
        std::uint32_t error = 0U;
        if (!processManager.getProcessId(handle, processId, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, processId);
        return true;
    };

    const auto getExitCodeProcess = [&processManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::uint32_t outputAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, outputAddress)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (outputAddress == 0U ||
            !guestMemory.canWrite(outputAddress, sizeof(std::uint32_t))) {
            environment.setLastError(998U); // ERROR_NOACCESS
            setEax(state, 0U);
            return true;
        }
        std::uint32_t exitCode = 0U;
        std::uint32_t error = 0U;
        if (!processManager.getExitCode(handle, exitCode, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        if (!guestMemory.write32(outputAddress, exitCode)) {
            environment.setLastError(998U);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto terminateProcess = [&processManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::uint32_t exitCode = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, exitCode)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        if (!processManager.terminateProcess(handle, exitCode, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        state.registers[static_cast<std::size_t>(Register32::edx)] = exitCode;
        state.eip = kGuestApiProcessExitAddress;
        return true;
    };

    const auto exitProcess = [&processManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t exitCode = 0U;
        if (!readArgument(guestMemory, stack, 0U, exitCode)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        if (!processManager.terminateProcess(
                kCurrentProcessPseudoHandle, exitCode, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        state.registers[static_cast<std::size_t>(Register32::edx)] = exitCode;
        state.eip = kGuestApiProcessExitAddress;
        return true;
    };

    const std::array<Definition, kProcessWin32ApiCount> definitions{{
        {"GetCurrentProcess", 0U, getCurrentProcess},
        {"OpenProcess", 12U, openProcess},
        {"GetProcessId", 4U, getProcessId},
        {"GetExitCodeProcess", 8U, getExitCodeProcess},
        {"TerminateProcess", 8U, terminateProcess, true},
        {"ExitProcess", 4U, exitProcess, true}
    }};

    for (std::size_t index = 0U; index < definitions.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        const auto& definition = definitions[index];
        if (!dispatcher.registerHandler(
                address, definition.cleanup, definition.handler,
                false, definition.terminatesProcess) ||
            !registry.registerFunction(
                "kernel32.dll", definition.name, address) ||
            !registry.registerFunction(
                "kernelbase.dll", definition.name, address)) {
            result.error = "Could not register a process API handler";
            return result;
        }
    }

    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
