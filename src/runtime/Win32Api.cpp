#include "wincompat/runtime/Win32Api.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <ratio>
#include <string>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState32;
using cpu::Memory32;
using cpu::Register32;
using cpu::Stack32;

constexpr std::uint32_t kThunkStride = 16U;
constexpr std::uint32_t kThunkBytes =
    static_cast<std::uint32_t>(kCoreWin32ApiCount) * kThunkStride;
constexpr std::uint64_t kFileTimeUnixEpochOffset = 116444736000000000ULL;
constexpr std::uint64_t kPerformanceFrequency = 1000000000ULL;

void setEax(CpuState32& state, std::uint32_t value) noexcept {
    state.registers[static_cast<std::size_t>(Register32::eax)] = value;
}

void setEdxEax(CpuState32& state, std::uint64_t value) noexcept {
    setEax(state, static_cast<std::uint32_t>(value & 0xFFFFFFFFULL));
    state.registers[static_cast<std::size_t>(Register32::edx)] =
        static_cast<std::uint32_t>(value >> 32U);
}

bool readStackArgument(const Memory32& memory,
                       const Stack32& stack,
                       std::size_t argumentIndex,
                       std::uint32_t& value) noexcept {
    const auto address =
        static_cast<std::uint64_t>(stack.stackPointer()) + 4ULL +
        (static_cast<std::uint64_t>(argumentIndex) * 4ULL);
    if (address > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    return memory.read32(static_cast<std::uint32_t>(address), value);
}

bool writeGuestU64(Memory32& memory,
                   std::uint32_t address,
                   std::uint64_t value) noexcept {
    const std::array<std::uint8_t, 8> bytes{
        static_cast<std::uint8_t>(value & 0xFFULL),
        static_cast<std::uint8_t>((value >> 8U) & 0xFFULL),
        static_cast<std::uint8_t>((value >> 16U) & 0xFFULL),
        static_cast<std::uint8_t>((value >> 24U) & 0xFFULL),
        static_cast<std::uint8_t>((value >> 32U) & 0xFFULL),
        static_cast<std::uint8_t>((value >> 40U) & 0xFFULL),
        static_cast<std::uint8_t>((value >> 48U) & 0xFFULL),
        static_cast<std::uint8_t>((value >> 56U) & 0xFFULL)
    };
    return memory.writeBytes(address, bytes);
}

struct ApiDefinition {
    const char* name;
    std::uint32_t stackCleanupBytes;
    GuestApiHandler handler;
};

} // namespace

Win32ApiEnvironment::Win32ApiEnvironment(std::uint32_t processId,
                                         std::uint32_t threadId) noexcept
    : processId_(processId == 0U ? 1U : processId),
      threadId_(threadId == 0U ? 1U : threadId),
      startTime_(std::chrono::steady_clock::now()) {}

std::uint32_t Win32ApiEnvironment::lastError() const noexcept {
    const auto found = threadLastErrors_.find(threadId_);
    return found == threadLastErrors_.end() ? lastError_ : found->second;
}

void Win32ApiEnvironment::setLastError(std::uint32_t value) noexcept {
    lastError_ = value;
    const auto found = threadLastErrors_.find(threadId_);
    if (found != threadLastErrors_.end()) {
        found->second = value;
    }
    if (lastErrorChangedCallback_) {
        try {
            lastErrorChangedCallback_(threadId_, value);
        } catch (...) {
            // Guest API error reporting must never unwind through dispatch.
        }
    }
}

std::uint32_t Win32ApiEnvironment::processId() const noexcept {
    return processId_;
}

std::uint32_t Win32ApiEnvironment::threadId() const noexcept {
    return threadId_;
}

void Win32ApiEnvironment::setThreadId(std::uint32_t value) noexcept {
    threadId_ = value == 0U ? 1U : value;
    const auto found = threadLastErrors_.find(threadId_);
    if (found != threadLastErrors_.end()) {
        lastError_ = found->second;
    }
}

bool Win32ApiEnvironment::registerThreadContext(
    std::uint32_t threadId) noexcept {
    if (threadId == 0U) {
        return false;
    }
    try {
        const auto initialValue = threadId == threadId_ ? lastError_ : 0U;
        threadLastErrors_.try_emplace(threadId, initialValue);
        return true;
    } catch (...) {
        return false;
    }
}

void Win32ApiEnvironment::releaseThreadContext(
    std::uint32_t threadId) noexcept {
    const auto found = threadLastErrors_.find(threadId);
    if (found != threadLastErrors_.end()) {
        if (threadId == threadId_) {
            lastError_ = found->second;
        }
        threadLastErrors_.erase(found);
    }
}

std::uint32_t Win32ApiEnvironment::lastErrorForThread(
    std::uint32_t threadId) const noexcept {
    const auto found = threadLastErrors_.find(threadId);
    if (found != threadLastErrors_.end()) {
        return found->second;
    }
    return threadId == threadId_ ? lastError_ : 0U;
}

void Win32ApiEnvironment::setLastErrorChangedCallback(
    std::function<void(std::uint32_t, std::uint32_t)> callback) {
    lastErrorChangedCallback_ = std::move(callback);
}

std::uint64_t Win32ApiEnvironment::elapsedMilliseconds() const noexcept {
    const auto elapsed = std::chrono::steady_clock::now() - startTime_;
    const auto milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    return milliseconds < 0 ? 0ULL : static_cast<std::uint64_t>(milliseconds);
}

std::uint64_t Win32ApiEnvironment::queryPerformanceTicks() const noexcept {
    const auto elapsed = std::chrono::steady_clock::now() - startTime_;
    const auto nanoseconds =
        std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
    return nanoseconds < 0 ? 0ULL : static_cast<std::uint64_t>(nanoseconds);
}

std::uint64_t Win32ApiEnvironment::systemTimeAsFileTime() noexcept {
    using FileTimeDuration =
        std::chrono::duration<std::int64_t, std::ratio<1, 10000000>>;
    const auto unixTicks = std::chrono::duration_cast<FileTimeDuration>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (unixTicks < 0) {
        const auto magnitude =
            static_cast<std::uint64_t>(-(unixTicks + 1)) + 1ULL;
        return magnitude > kFileTimeUnixEpochOffset
            ? 0ULL
            : kFileTimeUnixEpochOffset - magnitude;
    }
    return kFileTimeUnixEpochOffset + static_cast<std::uint64_t>(unixTicks);
}

Win32ApiInstallResult registerCoreWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& environment,
    std::uint32_t thunkBase) {
    Win32ApiInstallResult result{};
    result.thunkBase = thunkBase;

    if ((thunkBase % kThunkStride) != 0U) {
        result.error = "Win32 API thunk base must be 16-byte aligned";
        return result;
    }
    const auto thunkEnd = static_cast<std::uint64_t>(thunkBase) + kThunkBytes;
    const auto addressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) +
        1ULL;
    if (thunkEnd > addressSpaceEnd) {
        result.error = "Win32 API thunk range exceeds the guest address space";
        return result;
    }

    constexpr std::array<const char*, kCoreWin32ApiCount> apiNames{
        "GetLastError",
        "SetLastError",
        "GetTickCount",
        "GetTickCount64",
        "GetCurrentProcessId",
        "GetCurrentThreadId",
        "IsDebuggerPresent",
        "QueryPerformanceCounter",
        "QueryPerformanceFrequency",
        "GetSystemTimeAsFileTime"
    };

    // Reject collisions before mapping memory or changing either registry.
    for (std::size_t index = 0U; index < apiNames.size(); ++index) {
        const auto address = thunkBase +
            static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            result.error = "A Win32 API thunk address is already registered";
            return result;
        }

        pe::ImportedSymbol symbol{};
        symbol.name = apiNames[index];
        if (registry.resolve("kernel32.dll", symbol).status ==
                ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status ==
                ApiLookupStatus::found) {
            result.error = "A core Win32 API name is already registered";
            return result;
        }
    }

    const cpu::MemoryPermissions writable{true, true, false};
    const cpu::MemoryPermissions executable{true, false, true};
    if (!memory.map(thunkBase, kThunkBytes, writable)) {
        result.error = "Could not map the Win32 API thunk range";
        return result;
    }

    // UD2 makes accidental execution as ordinary guest code fail closed.
    std::vector<std::uint8_t> thunkBytes(kThunkBytes, 0x90U);
    for (std::size_t index = 0U; index < apiNames.size(); ++index) {
        const auto offset = index * static_cast<std::size_t>(kThunkStride);
        thunkBytes[offset] = 0x0FU;
        thunkBytes[offset + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, thunkBytes) ||
        !memory.protect(thunkBase, kThunkBytes, executable)) {
        static_cast<void>(memory.unmap(thunkBase, kThunkBytes));
        result.error = "Could not initialize executable Win32 API thunk slots";
        return result;
    }

    const auto getLastError = [&environment](
        CpuState32& state, Memory32&, const Stack32&) {
        setEax(state, environment.lastError());
        return true;
    };
    const auto setLastError = [&environment](
        CpuState32&, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t value = 0U;
        if (!readStackArgument(guestMemory, stack, 0U, value)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            return true;
        }
        environment.setLastError(value);
        return true;
    };
    const auto getTickCount = [&environment](
        CpuState32& state, Memory32&, const Stack32&) {
        setEax(state, static_cast<std::uint32_t>(
            environment.elapsedMilliseconds() & 0xFFFFFFFFULL));
        return true;
    };
    const auto getTickCount64 = [&environment](
        CpuState32& state, Memory32&, const Stack32&) {
        setEdxEax(state, environment.elapsedMilliseconds());
        return true;
    };
    const auto getCurrentProcessId = [&environment](
        CpuState32& state, Memory32&, const Stack32&) {
        setEax(state, environment.processId());
        return true;
    };
    const auto getCurrentThreadId = [&environment](
        CpuState32& state, Memory32&, const Stack32&) {
        setEax(state, environment.threadId());
        return true;
    };
    const auto isDebuggerPresent = [](
        CpuState32& state, Memory32&, const Stack32&) {
        setEax(state, 0U);
        return true;
    };
    const auto queryPerformanceCounter = [&environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t outputAddress = 0U;
        const bool validArgument =
            readStackArgument(guestMemory, stack, 0U, outputAddress);
        const bool written = validArgument && outputAddress != 0U &&
            writeGuestU64(
                guestMemory, outputAddress,
                environment.queryPerformanceTicks());
        if (!written) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };
    const auto queryPerformanceFrequency = [&environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t outputAddress = 0U;
        const bool validArgument =
            readStackArgument(guestMemory, stack, 0U, outputAddress);
        const bool written = validArgument && outputAddress != 0U &&
            writeGuestU64(
                guestMemory, outputAddress, kPerformanceFrequency);
        if (!written) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };
    const auto getSystemTimeAsFileTime = [&environment](
        CpuState32&, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t outputAddress = 0U;
        const bool validArgument =
            readStackArgument(guestMemory, stack, 0U, outputAddress);
        if (!validArgument || outputAddress == 0U ||
            !writeGuestU64(
                guestMemory, outputAddress,
                Win32ApiEnvironment::systemTimeAsFileTime())) {
            environment.setLastError(kWin32ErrorInvalidParameter);
        }
        return true;
    };

    const std::array<ApiDefinition, kCoreWin32ApiCount> definitions{{
        {"GetLastError", 0U, getLastError},
        {"SetLastError", 4U, setLastError},
        {"GetTickCount", 0U, getTickCount},
        {"GetTickCount64", 0U, getTickCount64},
        {"GetCurrentProcessId", 0U, getCurrentProcessId},
        {"GetCurrentThreadId", 0U, getCurrentThreadId},
        {"IsDebuggerPresent", 0U, isDebuggerPresent},
        {"QueryPerformanceCounter", 4U, queryPerformanceCounter},
        {"QueryPerformanceFrequency", 4U, queryPerformanceFrequency},
        {"GetSystemTimeAsFileTime", 4U, getSystemTimeAsFileTime}
    }};

    for (std::size_t index = 0U; index < definitions.size(); ++index) {
        const auto address = thunkBase +
            static_cast<std::uint32_t>(index) * kThunkStride;
        const auto& definition = definitions[index];
        if (!dispatcher.registerHandler(
                address, definition.stackCleanupBytes, definition.handler) ||
            !registry.registerFunction(
                "kernel32.dll", definition.name, address) ||
            !registry.registerFunction(
                "kernelbase.dll", definition.name, address)) {
            result.error = "Could not register a core Win32 API handler";
            return result;
        }
    }

    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

Win32ApiInstallResult registerRtlUnwindWin32Api(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    GuestApiHandler handler,
    std::uint32_t thunkBase) {
    constexpr std::uint32_t kRtlUnwindThunkStride = 16U;
    Win32ApiInstallResult result{};
    result.thunkBase = thunkBase;

    const auto thunkEnd =
        static_cast<std::uint64_t>(thunkBase) + kRtlUnwindThunkStride;
    const auto addressSpaceEnd =
        static_cast<std::uint64_t>(
            std::numeric_limits<std::uint32_t>::max()) + 1ULL;
    if (handler == nullptr || (thunkBase % kRtlUnwindThunkStride) != 0U ||
        thunkEnd > addressSpaceEnd) {
        result.error = "RtlUnwind thunk configuration is invalid";
        return result;
    }

    constexpr std::array<const char*, 3U> kExportModules{
        "kernel32.dll", "kernelbase.dll", "ntdll.dll"};
    pe::ImportedSymbol symbol{};
    symbol.name = "RtlUnwind";
    if (dispatcher.hasHandler(thunkBase)) {
        result.error = "The RtlUnwind thunk address is already registered";
        return result;
    }
    for (const auto* module : kExportModules) {
        if (registry.resolve(module, symbol).status == ApiLookupStatus::found) {
            result.error = "The RtlUnwind export is already registered";
            return result;
        }
    }

    if (!memory.map(
            thunkBase, kRtlUnwindThunkStride,
            cpu::MemoryPermissions{true, true, false})) {
        result.error = "Could not map the RtlUnwind API thunk";
        return result;
    }
    std::array<std::uint8_t, kRtlUnwindThunkStride> thunkBytes{};
    thunkBytes.fill(0x90U);
    thunkBytes[0U] = 0x0FU;
    thunkBytes[1U] = 0x0BU;
    if (!memory.writeBytes(thunkBase, thunkBytes) ||
        !memory.protect(
            thunkBase, kRtlUnwindThunkStride,
            cpu::MemoryPermissions{true, false, true})) {
        result.error = "Could not install the executable RtlUnwind thunk";
        return result;
    }

    // RtlUnwind is a non-local transfer and therefore must bypass the
    // dispatcher-generated RET and stdcall cleanup.
    if (!dispatcher.registerHandler(
            thunkBase, 0U, std::move(handler),
            false, false, true)) {
        result.error = "Could not register the RtlUnwind dispatcher handler";
        return result;
    }
    for (const auto* module : kExportModules) {
        if (!registry.registerFunction(module, "RtlUnwind", thunkBase)) {
            result.error = "Could not register the RtlUnwind module export";
            return result;
        }
    }

    result.success = true;
    result.apiCount = 1U;
    return result;
}

} // namespace wincompat::runtime
