#include "wincompat/runtime/Win32ProcessApi.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>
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

bool readProcessString(
    const Memory32& memory, std::uint32_t address, bool wide,
    bool allowEmpty, std::string& value, std::uint32_t& error) {
    constexpr std::uint32_t kMaximumCharacters = 32768U;
    value.clear();
    error = kProcessErrorNoAccess;
    if (address == 0U) {
        error = 0U;
        return allowEmpty;
    }
    try {
        value.reserve(256U);
        for (std::uint32_t index = 0U; index < kMaximumCharacters; ++index) {
            const auto current = static_cast<std::uint64_t>(address) +
                static_cast<std::uint64_t>(index) * (wide ? 2ULL : 1ULL);
            if (current + (wide ? 1ULL : 0ULL) >
                std::numeric_limits<std::uint32_t>::max()) return false;
            std::uint16_t unit = 0U;
            if (wide) {
                std::uint8_t low = 0U;
                std::uint8_t high = 0U;
                if (!memory.read8(static_cast<std::uint32_t>(current), low) ||
                    !memory.read8(static_cast<std::uint32_t>(current + 1ULL), high)) {
                    return false;
                }
                unit = static_cast<std::uint16_t>(low) |
                    static_cast<std::uint16_t>(high << 8U);
            } else {
                std::uint8_t byte = 0U;
                if (!memory.read8(static_cast<std::uint32_t>(current), byte)) {
                    return false;
                }
                if (byte >= 0x80U) {
                    error = kProcessErrorNoUnicodeTranslation;
                    return false;
                }
                unit = byte;
            }
            if (unit == 0U) return allowEmpty || !value.empty();
            std::uint32_t point = unit;
            if (wide && unit >= 0xD800U && unit <= 0xDBFFU) {
                if (index + 1U >= kMaximumCharacters) return false;
                std::uint8_t low = 0U;
                std::uint8_t high = 0U;
                const auto next = current + 2ULL;
                if (next + 1ULL > std::numeric_limits<std::uint32_t>::max() ||
                    !memory.read8(static_cast<std::uint32_t>(next), low) ||
                    !memory.read8(static_cast<std::uint32_t>(next + 1ULL), high)) {
                    return false;
                }
                const auto trail = static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(low) |
                    static_cast<std::uint16_t>(high << 8U));
                if (trail < 0xDC00U || trail > 0xDFFFU) {
                    error = kProcessErrorNoUnicodeTranslation;
                    return false;
                }
                point = 0x10000U +
                    ((static_cast<std::uint32_t>(unit) - 0xD800U) << 10U) +
                    (static_cast<std::uint32_t>(trail) - 0xDC00U);
                ++index;
            } else if (wide && unit >= 0xDC00U && unit <= 0xDFFFU) {
                error = kProcessErrorNoUnicodeTranslation;
                return false;
            }
            if (point <= 0x7FU) {
                value.push_back(static_cast<char>(point));
            } else if (point <= 0x7FFU) {
                value.push_back(static_cast<char>(0xC0U | (point >> 6U)));
                value.push_back(static_cast<char>(0x80U | (point & 0x3FU)));
            } else if (point <= 0xFFFFU) {
                value.push_back(static_cast<char>(0xE0U | (point >> 12U)));
                value.push_back(static_cast<char>(0x80U | ((point >> 6U) & 0x3FU)));
                value.push_back(static_cast<char>(0x80U | (point & 0x3FU)));
            } else {
                value.push_back(static_cast<char>(0xF0U | (point >> 18U)));
                value.push_back(static_cast<char>(0x80U | ((point >> 12U) & 0x3FU)));
                value.push_back(static_cast<char>(0x80U | ((point >> 6U) & 0x3FU)));
                value.push_back(static_cast<char>(0x80U | (point & 0x3FU)));
            }
        }
    } catch (...) {
        error = 8U;
        value.clear();
        return false;
    }
    error = 206U; // ERROR_FILENAME_EXCED_RANGE
    return false;
}

std::string applicationNameFromCommandLine(const std::string& commandLine) {
    std::size_t position = 0U;
    while (position < commandLine.size() &&
           (commandLine[position] == ' ' || commandLine[position] == '\t')) {
        ++position;
    }
    if (position == commandLine.size()) return {};
    const auto quoted = commandLine[position] == '"';
    if (quoted) ++position;
    const auto start = position;
    while (position < commandLine.size() &&
           (quoted ? commandLine[position] != '"'
                   : commandLine[position] != ' ' && commandLine[position] != '\t')) {
        ++position;
    }
    return commandLine.substr(start, position - start);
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

void GuestProcessManager32::setChildProcessLauncher(
    GuestChildProcessLauncher32 launcher) {
    childProcessLauncher_ = std::move(launcher);
}

bool GuestProcessManager32::launchChild(
    const GuestChildProcessRequest32& request,
    Memory32& parentMemory, std::uint32_t& error) noexcept {
    error = 0U;
    if (!childProcessLauncher_) {
        error = kProcessErrorNotSupported;
        return false;
    }
    if (request.processInformationAddress == 0U ||
        !parentMemory.canWrite(request.processInformationAddress, 16U)) {
        error = kProcessErrorNoAccess;
        return false;
    }
    GuestChildProcessOperations32 operations{};
    std::shared_ptr<ChildProcessState> process;
    bool childRegistered = false;
    std::uint32_t processHandle = 0U;
    std::uint32_t threadHandle = 0U;
    const auto terminateUnpublished = [&operations, &process]() noexcept {
        std::uint32_t ignoredError = 0U;
        try {
            if (process && process->operations.terminate) {
                static_cast<void>(process->operations.terminate(
                    1U, ignoredError));
            } else if (operations.terminate) {
                static_cast<void>(operations.terminate(1U, ignoredError));
            }
        } catch (...) {
        }
    };
    try {
        reapCompletedChildProcesses();
        if (childProcessesById_.size() >= kMaximumChildProcesses) {
            error = 8U;
            return false;
        }
        if (!childProcessLauncher_(request, parentMemory, operations, error)) {
            terminateUnpublished();
            if (error == 0U) error = kProcessErrorNotSupported;
            return false;
        }
        if (operations.processId == 0U || operations.threadId == 0U ||
            !operations.wait || !operations.terminate ||
            !operations.processExitCode || !operations.threadExitCode) {
            terminateUnpublished();
            error = kProcessErrorInvalidParameter;
            return false;
        }
        process = std::make_shared<ChildProcessState>();
        process->operations = std::move(operations);
        if (process->operations.processId == processId_ ||
            childProcessesById_.find(process->operations.processId) !=
                childProcessesById_.end()) {
            terminateUnpublished();
            error = kProcessErrorInvalidParameter;
            return false;
        }
        const auto childProcessInserted = childProcessesById_.emplace(
            process->operations.processId, process).second;
        if (!childProcessInserted) {
            terminateUnpublished();
            error = kProcessErrorInvalidParameter;
            return false;
        }
        childRegistered = true;
        processHandle = allocateHandle();
        threadHandle = allocateHandle();
        if (processHandle == 0U || threadHandle == 0U ||
            processHandle == threadHandle) {
            terminateUnpublished();
            childProcessesById_.erase(process->operations.processId);
            childRegistered = false;
            error = 8U;
            return false;
        }
        const auto processInserted = childHandles_.emplace(
            processHandle, ChildHandle{process, false}).second;
        if (!processInserted) {
            terminateUnpublished();
            childProcessesById_.erase(process->operations.processId);
            childRegistered = false;
            error = 8U;
            return false;
        }
        try {
            if (!childHandles_.emplace(
                    threadHandle, ChildHandle{process, true}).second) {
                childHandles_.erase(processHandle);
                terminateUnpublished();
                childProcessesById_.erase(process->operations.processId);
                childRegistered = false;
                error = 8U;
                return false;
            }
        } catch (...) {
            childHandles_.erase(processHandle);
            throw;
        }
        const auto address = request.processInformationAddress;
        const bool written =
            parentMemory.write32(address, processHandle) &&
            parentMemory.write32(address + 4U, threadHandle) &&
            parentMemory.write32(address + 8U, process->operations.processId) &&
            parentMemory.write32(address + 12U, process->operations.threadId);
        if (!written) {
            childHandles_.erase(threadHandle);
            childHandles_.erase(processHandle);
            terminateUnpublished();
            childProcessesById_.erase(process->operations.processId);
            childRegistered = false;
            error = kProcessErrorNoAccess;
            return false;
        }
        return true;
    } catch (...) {
        terminateUnpublished();
        if (threadHandle != 0U) childHandles_.erase(threadHandle);
        if (processHandle != 0U) childHandles_.erase(processHandle);
        if (childRegistered && process) {
            childProcessesById_.erase(process->operations.processId);
        }
        error = 8U;
        return false;
    }
}

std::uint32_t GuestProcessManager32::processId() const noexcept {
    return processId_;
}

std::uint32_t GuestProcessManager32::allocateHandle() noexcept {
    constexpr std::uint32_t kMaximumAttempts = 1024U;
    for (std::uint32_t attempt = 0U; attempt < kMaximumAttempts; ++attempt) {
        const auto candidate = nextHandle_;
        if (nextHandle_ == kLastProcessHandle) {
            nextHandle_ = kFirstProcessHandle;
        } else {
            ++nextHandle_;
        }
        if (candidate != 0U &&
            candidate != kCurrentProcessPseudoHandle &&
            handles_.find(candidate) == handles_.end() &&
            childHandles_.find(candidate) == childHandles_.end()) {
            return candidate;
        }
    }
    return 0U;
}

void GuestProcessManager32::reapCompletedChildProcesses() noexcept {
    auto child = childProcessesById_.begin();
    while (child != childProcessesById_.end()) {
        const auto& process = child->second;
        if (process.use_count() != 1) {
            ++child;
            continue;
        }
        bool signaled = false;
        std::uint32_t ignoredError = 0U;
        bool waitSucceeded = false;
        try {
            waitSucceeded = process->operations.wait(
                false, 0U, signaled, ignoredError);
        } catch (...) {
        }
        if (waitSucceeded && signaled) {
            child = childProcessesById_.erase(child);
        } else {
            ++child;
        }
    }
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
    if (processId == 0U) {
        error = kProcessErrorInvalidParameter;
        return false;
    }
    if ((desiredAccess & ~kAllowedAccess) != 0U) {
        error = kProcessErrorAccessDenied;
        return false;
    }
    std::shared_ptr<ChildProcessState> childProcess;
    if (processId != processId_) {
        const auto child = childProcessesById_.find(processId);
        if (child != childProcessesById_.end()) childProcess = child->second;
        if (!childProcess) {
            error = kProcessErrorInvalidParameter;
            return false;
        }
    }
    const auto candidate = allocateHandle();
    if (candidate == 0U) {
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }
    try {
        handles_.emplace(candidate,
            ProcessHandle{desiredAccess, processId, std::move(childProcess)});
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
    error = 0U;
    const auto child = childHandles_.find(processHandle);
    if (child != childHandles_.end() && !child->second.threadHandle) {
        processId = child->second.process->operations.processId;
        return true;
    }
    if (!hasAccess(processHandle, kProcessAccessQueryLimitedInformation, error) &&
        !hasAccess(processHandle, kProcessAccessQueryInformation, error)) {
        return false;
    }
    const auto handle = handles_.find(processHandle);
    processId = handle == handles_.end()
        ? processId_ : handle->second.processId;
    return true;
}

bool GuestProcessManager32::getExitCode(
    std::uint32_t processHandle,
    std::uint32_t& exitCode,
    std::uint32_t& error) const noexcept {
    exitCode = 0U;
    error = 0U;
    const auto child = childHandles_.find(processHandle);
    if (child != childHandles_.end() && !child->second.threadHandle) {
        error = 0U;
        try {
            if (child->second.process->operations.processExitCode(exitCode, error)) {
                return true;
            }
        } catch (...) {
            error = 8U;
        }
        if (error == 0U) error = kProcessErrorInvalidParameter;
        return false;
    }
    if (processHandle == kCurrentProcessPseudoHandle) {
        exitCode = exitCode_;
        return true;
    }
    if (!hasAccess(processHandle, kProcessAccessQueryInformation, error) &&
        !hasAccess(processHandle, kProcessAccessQueryLimitedInformation, error)) {
        return false;
    }
    const auto handle = handles_.find(processHandle);
    if (handle != handles_.end() && handle->second.childProcess) {
        try {
            if (handle->second.childProcess->operations.processExitCode(
                    exitCode, error)) return true;
            if (error == 0U) error = kProcessErrorInvalidParameter;
            return false;
        } catch (...) {
            error = 8U;
            return false;
        }
    }
    exitCode = exitCode_;
    return true;
}

bool GuestProcessManager32::terminateProcess(
    std::uint32_t processHandle,
    std::uint32_t exitCode,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto child = childHandles_.find(processHandle);
    if (child != childHandles_.end() && !child->second.threadHandle) {
        try {
            if (!child->second.process->operations.terminate(exitCode, error)) {
                if (error == 0U) error = kProcessErrorInvalidParameter;
                return false;
            }
            return true;
        } catch (...) {
            error = 8U;
            return false;
        }
    }
    if (!hasAccess(processHandle, kProcessAccessTerminate, error)) {
        return false;
    }
    const auto handle = handles_.find(processHandle);
    if (handle != handles_.end() && handle->second.childProcess) {
        try {
            if (handle->second.childProcess->operations.terminate(
                    exitCode, error)) return true;
            if (error == 0U) error = kProcessErrorInvalidParameter;
            return false;
        } catch (...) {
            error = 8U;
            return false;
        }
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
    const auto child = childHandles_.find(processHandle);
    if (child != childHandles_.end()) {
        childHandles_.erase(child);
        return true;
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
    const auto child = childHandles_.find(processHandle);
    if (child != childHandles_.end()) return !child->second.threadHandle;
    return processHandle == kCurrentProcessPseudoHandle ||
        handles_.find(processHandle) != handles_.end();
}

bool GuestProcessManager32::isChildHandle(
    std::uint32_t handle, bool& threadHandle) const noexcept {
    const auto child = childHandles_.find(handle);
    if (child != childHandles_.end()) {
        threadHandle = child->second.threadHandle;
        return true;
    }
    const auto process = handles_.find(handle);
    if (process == handles_.end() || !process->second.childProcess) return false;
    threadHandle = false;
    return true;
}

bool GuestProcessManager32::waitForChild(
    std::uint32_t handle, std::uint32_t timeout,
    bool& signaled, std::uint32_t& error) const noexcept {
    signaled = false;
    error = 0U;
    std::shared_ptr<ChildProcessState> process;
    bool threadHandle = false;
    const auto child = childHandles_.find(handle);
    if (child != childHandles_.end()) {
        process = child->second.process;
        threadHandle = child->second.threadHandle;
    } else {
        const auto opened = handles_.find(handle);
        if (opened != handles_.end()) {
            if ((opened->second.access & kProcessAccessSynchronize) == 0U) {
                error = kProcessErrorAccessDenied;
                return false;
            }
            process = opened->second.childProcess;
        }
    }
    if (!process) {
        error = kProcessErrorInvalidHandle;
        return false;
    }
    try {
        if (process->operations.wait(
                threadHandle, timeout, signaled, error)) return true;
        if (error == 0U) error = kProcessErrorInvalidParameter;
        return false;
    } catch (...) {
        error = 8U;
        return false;
    }
}

bool GuestProcessManager32::getChildExitCode(
    std::uint32_t handle, std::uint32_t& exitCode,
    std::uint32_t& error) const noexcept {
    exitCode = 0U;
    error = 0U;
    std::shared_ptr<ChildProcessState> process;
    bool threadHandle = false;
    const auto child = childHandles_.find(handle);
    if (child != childHandles_.end()) {
        if (!child->second.threadHandle) {
            error = kProcessErrorInvalidHandle;
            return false;
        }
        process = child->second.process;
        threadHandle = child->second.threadHandle;
    } else {
        error = kProcessErrorInvalidHandle;
        return false;
    }
    if (!process) {
        error = kProcessErrorInvalidHandle;
        return false;
    }
    try {
        const auto& query = threadHandle
            ? process->operations.threadExitCode
            : process->operations.processExitCode;
        if (query(exitCode, error)) return true;
        if (error == 0U) error = kProcessErrorInvalidParameter;
        return false;
    } catch (...) {
        error = 8U;
        return false;
    }
}

bool GuestProcessManager32::getChildThreadId(
    std::uint32_t handle, std::uint32_t& threadId,
    std::uint32_t& error) const noexcept {
    threadId = 0U;
    error = 0U;
    const auto child = childHandles_.find(handle);
    if (child == childHandles_.end() || !child->second.threadHandle ||
        !child->second.process) {
        error = kProcessErrorInvalidHandle;
        return false;
    }
    threadId = child->second.process->operations.threadId;
    return true;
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
        "CreateProcessA", "CreateProcessW",
        "GetCurrentProcess", "OpenProcess", "GetProcessId",
        "GetExitCodeProcess", "TerminateProcess", "ExitProcess",
        "WaitForSingleObject"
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
        if (processManager.terminationRequested()) {
            state.eip = kGuestApiProcessExitAddress;
        }
        return true;
    };

    const auto waitForSingleObject = [&processManager, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::uint32_t timeout = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, timeout)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0xFFFFFFFFU);
            return true;
        }
        bool signaled = false;
        std::uint32_t error = 0U;
        if (!processManager.waitForChild(handle, timeout, signaled, error)) {
            environment.setLastError(error);
            setEax(state, 0xFFFFFFFFU);
            return true;
        }
        setEax(state, signaled ? 0U : 0x00000102U);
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

    const auto makeCreateProcess = [&processManager, &environment](bool wide) {
        return [&processManager, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            try {
                std::array<std::uint32_t, 10U> arguments{};
                for (std::size_t index = 0U; index < arguments.size(); ++index) {
                    if (!readArgument(guestMemory, stack, index, arguments[index])) {
                        environment.setLastError(kProcessErrorInvalidParameter);
                        setEax(state, 0U);
                        return true;
                    }
                }
                const auto applicationAddress = arguments[0U];
                const auto commandLineAddress = arguments[1U];
                const auto inheritHandles = arguments[4U];
                const auto startupAddress = arguments[8U];
                const auto processInformationAddress = arguments[9U];
                if (inheritHandles > 1U || startupAddress == 0U ||
                    processInformationAddress == 0U) {
                    environment.setLastError(kProcessErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                std::uint32_t startupSize = 0U;
                if (!guestMemory.read32(startupAddress, startupSize) ||
                    startupSize < 68U ||
                    !guestMemory.canRead(startupAddress, 68U)) {
                    environment.setLastError(kProcessErrorNoAccess);
                    setEax(state, 0U);
                    return true;
                }
                if (!guestMemory.canWrite(processInformationAddress, 16U)) {
                    environment.setLastError(kProcessErrorNoAccess);
                    setEax(state, 0U);
                    return true;
                }

                GuestChildProcessRequest32 request{};
                request.wide = wide;
                request.processAttributesAddress = arguments[2U];
                request.threadAttributesAddress = arguments[3U];
                request.inheritHandles = inheritHandles;
                request.creationFlags = arguments[5U];
                request.environmentAddress = arguments[6U];
                request.startupInfoAddress = startupAddress;
                request.processInformationAddress = processInformationAddress;
                std::uint32_t stringError = kProcessErrorInvalidParameter;
                if (!readProcessString(guestMemory, applicationAddress, wide,
                                       true, request.applicationName, stringError) ||
                    !readProcessString(guestMemory, commandLineAddress, wide,
                                       true, request.commandLine, stringError) ||
                    !readProcessString(guestMemory, arguments[7U], wide,
                                       true, request.currentDirectory, stringError)) {
                    environment.setLastError(stringError);
                    setEax(state, 0U);
                    return true;
                }
                if (request.applicationName.empty()) {
                    request.applicationName = applicationNameFromCommandLine(
                        request.commandLine);
                }
                if (request.applicationName.empty()) {
                    environment.setLastError(kProcessErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                std::uint32_t error = 0U;
                if (!processManager.launchChild(request, guestMemory, error)) {
                    environment.setLastError(error);
                    setEax(state, 0U);
                    return true;
                }
                std::array<std::uint32_t, 4U> processInformation{};
                bool completeInformation = true;
                for (std::size_t index = 0U;
                     index < processInformation.size(); ++index) {
                    completeInformation = completeInformation &&
                        guestMemory.read32(processInformationAddress +
                            static_cast<std::uint32_t>(index * 4U),
                            processInformation[index]) &&
                        processInformation[index] != 0U;
                }
                if (!completeInformation) {
                    environment.setLastError(kProcessErrorNoAccess);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, 1U);
                return true;
            } catch (...) {
                environment.setLastError(8U);
                setEax(state, 0U);
                return true;
            }
        };
    };

    const std::array<Definition, kProcessWin32ApiCount> definitions{{
        {"CreateProcessA", 40U, makeCreateProcess(false)},
        {"CreateProcessW", 40U, makeCreateProcess(true)},
        {"GetCurrentProcess", 0U, getCurrentProcess},
        {"OpenProcess", 12U, openProcess},
        {"GetProcessId", 4U, getProcessId},
        {"GetExitCodeProcess", 8U, getExitCodeProcess},
        {"TerminateProcess", 8U, terminateProcess, true},
        {"ExitProcess", 4U, exitProcess, true},
        {"WaitForSingleObject", 8U, waitForSingleObject}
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
