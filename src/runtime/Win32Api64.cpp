#include "wincompat/runtime/Win32Api64.hpp"
#include "wincompat/runtime/Win32MemoryApi64.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <new>
#include <ratio>
#include <vector>

namespace wincompat::runtime {
namespace {

constexpr std::uint64_t kThunkStride = 16U;
constexpr std::uint64_t kThunkBytes =
    static_cast<std::uint64_t>(kCoreWin32Api64Count) * kThunkStride;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;
constexpr std::uint64_t kFileTimeUnixEpochOffset = 116444736000000000ULL;
constexpr std::uint64_t kPerformanceFrequency = 1000000000ULL;
constexpr std::uint32_t kWindows10Version19045 = 0x4A61000AU;

using cpu::CpuState64;
using cpu::Memory64;
using cpu::Register64;

std::uint64_t argument(const CpuState64& state, std::size_t index) noexcept {
    constexpr std::array<Register64, 4U> kArgumentRegisters{
        Register64::rcx, Register64::rdx, Register64::r8, Register64::r9
    };
    if (index >= kArgumentRegisters.size()) {
        return 0U;
    }
    return state.registers[cpu::registerIndex(kArgumentRegisters[index])];
}

void setReturnValue(CpuState64& state, std::uint64_t value) noexcept {
    state.registers[cpu::registerIndex(Register64::rax)] = value;
}

bool writeX64SystemInfo(Memory64& memory, std::uint64_t output) noexcept {
    // SYSTEM_INFO has a 48-byte x64 layout. Report a stable Windows x64 guest
    // profile independent of the host CPU (for example ARM64 on iOS).
    if (output == 0U || !memory.canWrite(output, 48U)) return false;
    std::array<std::uint8_t, 48U> info{};
    const auto store16 = [&info](std::size_t offset, std::uint16_t value) {
        info[offset] = static_cast<std::uint8_t>(value);
        info[offset + 1U] = static_cast<std::uint8_t>(value >> 8U);
    };
    const auto store32 = [&info](std::size_t offset, std::uint32_t value) {
        for (std::size_t byte = 0U; byte < 4U; ++byte) {
            info[offset + byte] = static_cast<std::uint8_t>(value >> (byte * 8U));
        }
    };
    const auto store64 = [&info](std::size_t offset, std::uint64_t value) {
        for (std::size_t byte = 0U; byte < 8U; ++byte) {
            info[offset + byte] = static_cast<std::uint8_t>(value >> (byte * 8U));
        }
    };
    store16(0U, 9U); // PROCESSOR_ARCHITECTURE_AMD64
    store32(4U, 0x1000U);
    store64(8U, 0x0000000000010000ULL);
    store64(16U, 0x00007FFFFFFEFFFFULL);
    store64(24U, 1U); // one modeled guest processor
    store32(32U, 1U);
    store32(36U, 8664U); // PROCESSOR_AMD64
    store32(40U, 0x10000U);
    store16(44U, 6U);
    store16(46U, 0U);
    return memory.writeBytes(output, info);
}

std::uint32_t guestPageProtection(
    cpu::MemoryPermissions64 permissions) noexcept {
    if (permissions.executable) {
        return permissions.writable ? 0x40U
            : permissions.readable ? 0x20U : 0x10U;
    }
    return permissions.writable ? 0x04U
        : permissions.readable ? 0x02U : 0x01U;
}

bool writeMemoryBasicInformation64(
    Memory64& memory, std::uint64_t output,
    const cpu::MemoryRegionInfo64& region, bool mapped) noexcept {
    constexpr std::size_t kStructureSize = 48U;
    if (output == 0U || !memory.canWrite(output, kStructureSize)) return false;
    std::array<std::uint8_t, kStructureSize> bytes{};
    const auto store32 = [&bytes](std::size_t offset, std::uint32_t value) {
        for (std::size_t byte = 0U; byte < 4U; ++byte) {
            bytes[offset + byte] = static_cast<std::uint8_t>(value >> (byte * 8U));
        }
    };
    const auto store64 = [&bytes](std::size_t offset, std::uint64_t value) {
        for (std::size_t byte = 0U; byte < 8U; ++byte) {
            bytes[offset + byte] = static_cast<std::uint8_t>(value >> (byte * 8U));
        }
    };
    const auto protection = mapped ? guestPageProtection(region.permissions) : 0U;
    store64(0U, region.base);
    store64(8U, mapped ? region.base : 0U);
    store32(16U, mapped ? protection : 0U);
    store64(24U, region.size);
    store32(32U, mapped ? 0x1000U : 0x10000U);
    store32(36U, protection);
    store32(40U, mapped ? 0x20000U : 0U);
    return memory.writeBytes(output, bytes);
}

bool writeMemoryBasicInformation64(
    Memory64& memory, std::uint64_t output,
    const GuestMemoryInformation64& information) noexcept {
    constexpr std::size_t kStructureSize = 48U;
    if (output == 0U || !memory.canWrite(output, kStructureSize)) return false;
    std::array<std::uint8_t, kStructureSize> bytes{};
    const auto store32 = [&bytes](std::size_t offset, std::uint32_t value) {
        for (std::size_t byte = 0U; byte < 4U; ++byte) {
            bytes[offset + byte] = static_cast<std::uint8_t>(value >> (byte * 8U));
        }
    };
    const auto store64 = [&bytes](std::size_t offset, std::uint64_t value) {
        for (std::size_t byte = 0U; byte < 8U; ++byte) {
            bytes[offset + byte] = static_cast<std::uint8_t>(value >> (byte * 8U));
        }
    };
    store64(0U, information.baseAddress);
    store64(8U, information.allocationBase);
    store32(16U, information.allocationProtection);
    store64(24U, information.regionSize);
    store32(32U, information.state);
    store32(36U, information.protection);
    store32(40U, information.type);
    return memory.writeBytes(output, bytes);
}

struct FileTimeSystemFields64 {
    std::uint16_t year{0U};
    std::uint16_t month{0U};
    std::uint16_t dayOfWeek{0U};
    std::uint16_t day{0U};
    std::uint16_t hour{0U};
    std::uint16_t minute{0U};
    std::uint16_t second{0U};
    std::uint16_t milliseconds{0U};
};

bool decodeFileTime64(
    std::uint64_t ticks, FileTimeSystemFields64& fields) noexcept {
    constexpr std::uint64_t kTicksPerDay = 864000000000ULL;
    constexpr std::uint64_t kTicksPerSecond = 10000000ULL;
    if (ticks > static_cast<std::uint64_t>(
            std::numeric_limits<std::int64_t>::max())) return false;
    const auto wholeDays = ticks / kTicksPerDay;
    const auto remainder = ticks % kTicksPerDay;
    const std::chrono::sys_days epoch{
        std::chrono::year{1601} / 1 / 1};
    const auto datePoint = epoch + std::chrono::days{
        static_cast<std::int64_t>(wholeDays)};
    const std::chrono::year_month_day date{datePoint};
    if (!date.ok()) return false;
    const auto wholeSeconds = remainder / kTicksPerSecond;
    fields.year = static_cast<std::uint16_t>(static_cast<int>(date.year()));
    fields.month = static_cast<std::uint16_t>(static_cast<unsigned>(date.month()));
    fields.dayOfWeek = static_cast<std::uint16_t>(
        std::chrono::weekday{datePoint}.c_encoding());
    fields.day = static_cast<std::uint16_t>(static_cast<unsigned>(date.day()));
    fields.hour = static_cast<std::uint16_t>(wholeSeconds / 3600U);
    fields.minute = static_cast<std::uint16_t>((wholeSeconds / 60U) % 60U);
    fields.second = static_cast<std::uint16_t>(wholeSeconds % 60U);
    fields.milliseconds = static_cast<std::uint16_t>(
        (remainder % kTicksPerSecond) / 10000U);
    return true;
}

bool encodeDosDateTime64(
    std::uint16_t dosDate, std::uint16_t dosTime,
    std::uint64_t& fileTime) noexcept {
    constexpr std::uint64_t kTicksPerDay = 864000000000ULL;
    constexpr std::uint64_t kTicksPerSecond = 10000000ULL;
    const auto year = 1980 + static_cast<int>((dosDate >> 9U) & 0x7FU);
    const auto month = static_cast<unsigned>((dosDate >> 5U) & 0x0FU);
    const auto day = static_cast<unsigned>(dosDate & 0x1FU);
    const auto hour = static_cast<unsigned>((dosTime >> 11U) & 0x1FU);
    const auto minute = static_cast<unsigned>((dosTime >> 5U) & 0x3FU);
    const auto second = static_cast<unsigned>(dosTime & 0x1FU) * 2U;
    const std::chrono::year_month_day date{
        std::chrono::year{year}, std::chrono::month{month},
        std::chrono::day{day}};
    if (!date.ok() || hour > 23U || minute > 59U || second > 59U) return false;
    const std::chrono::sys_days epoch{
        std::chrono::year{1601} / 1 / 1};
    const auto dayCount = (std::chrono::sys_days{date} - epoch).count();
    if (dayCount < 0) return false;
    const auto seconds = static_cast<std::uint64_t>(hour) * 3600U +
        static_cast<std::uint64_t>(minute) * 60U + second;
    const auto days = static_cast<std::uint64_t>(dayCount);
    if (days > (std::numeric_limits<std::uint64_t>::max() -
                seconds * kTicksPerSecond) / kTicksPerDay) return false;
    fileTime = days * kTicksPerDay + seconds * kTicksPerSecond;
    return true;
}

bool writeWord64(Memory64& memory, std::uint64_t address,
                 std::uint16_t value) noexcept {
    const std::array<std::uint8_t, 2U> bytes{
        static_cast<std::uint8_t>(value),
        static_cast<std::uint8_t>(value >> 8U)};
    return memory.writeBytes(address, bytes);
}

struct ApiDefinition64 {
    const char* name;
    GuestApiHandler64 handler;
};

} // namespace

Win32ApiEnvironment64::Win32ApiEnvironment64(
    std::uint32_t processId, std::uint32_t threadId) noexcept
    : processId_(processId == 0U ? 1U : processId),
      threadId_(threadId == 0U ? 1U : threadId),
      startTime_(std::chrono::steady_clock::now()) {}

std::uint32_t Win32ApiEnvironment64::lastError() const noexcept {
    const auto it = threadLastErrorSlots_.find(threadId_);
    if (it == threadLastErrorSlots_.end()) return 0U;
    const auto& slot = it->second;
    if (slot.memory != nullptr && slot.guestAddress != 0U) {
        std::array<std::uint8_t, 4U> bytes{};
        if (slot.memory->readBytes(slot.guestAddress, bytes)) {
            return static_cast<std::uint32_t>(bytes[0U]) |
                (static_cast<std::uint32_t>(bytes[1U]) << 8U) |
                (static_cast<std::uint32_t>(bytes[2U]) << 16U) |
                (static_cast<std::uint32_t>(bytes[3U]) << 24U);
        }
    }
    return slot.fallbackValue;
}

void Win32ApiEnvironment64::setLastError(std::uint32_t value) noexcept {
    auto it = threadLastErrorSlots_.find(threadId_);
    if (it == threadLastErrorSlots_.end()) {
        try {
            it = threadLastErrorSlots_.try_emplace(threadId_).first;
        } catch (...) {
            return;
        }
    }
    auto& slot = it->second;
    slot.fallbackValue = value;
    if (slot.memory != nullptr && slot.guestAddress != 0U) {
        const std::array<std::uint8_t, 4U> bytes{
            static_cast<std::uint8_t>(value),
            static_cast<std::uint8_t>(value >> 8U),
            static_cast<std::uint8_t>(value >> 16U),
            static_cast<std::uint8_t>(value >> 24U)
        };
        static_cast<void>(slot.memory->writeBytes(slot.guestAddress, bytes));
    }
}

bool Win32ApiEnvironment64::bindThreadLastErrorSlot(
    cpu::Memory64& memory, std::uint64_t guestAddress) noexcept {
    return bindThreadLastErrorSlot(threadId_, memory, guestAddress);
}

bool Win32ApiEnvironment64::bindThreadLastErrorSlot(
    std::uint32_t threadId, cpu::Memory64& memory,
    std::uint64_t guestAddress) noexcept {
    if (threadId == 0U || guestAddress == 0U ||
        !memory.canWrite(guestAddress, 4U)) return false;
    try {
        const auto existing = threadLastErrorSlots_.find(threadId);
        if (existing != threadLastErrorSlots_.end() &&
            existing->second.memory == &memory &&
            existing->second.guestAddress == guestAddress) {
            return true;
        }
        auto& slot = threadLastErrorSlots_[threadId];
        slot.memory = &memory;
        slot.guestAddress = guestAddress;
        const std::array<std::uint8_t, 4U> bytes{
            static_cast<std::uint8_t>(slot.fallbackValue),
            static_cast<std::uint8_t>(slot.fallbackValue >> 8U),
            static_cast<std::uint8_t>(slot.fallbackValue >> 16U),
            static_cast<std::uint8_t>(slot.fallbackValue >> 24U)
        };
        return memory.writeBytes(guestAddress, bytes);
    } catch (...) {
        return false;
    }
}

bool Win32ApiEnvironment64::bindThreadTebLastErrorSlot(
    cpu::Memory64& memory, std::uint64_t tebBase) noexcept {
    return bindThreadTebLastErrorSlot(threadId_, memory, tebBase);
}

bool Win32ApiEnvironment64::bindThreadTebLastErrorSlot(
    std::uint32_t threadId, cpu::Memory64& memory,
    std::uint64_t tebBase) noexcept {
    if (tebBase == 0U ||
        tebBase > std::numeric_limits<std::uint64_t>::max() -
            kGuestTeb64LastErrorValueOffset) {
        return false;
    }
    return bindThreadLastErrorSlot(
        threadId, memory, tebBase + kGuestTeb64LastErrorValueOffset);
}

std::uint32_t Win32ApiEnvironment64::processId() const noexcept {
    return processId_;
}

std::uint32_t Win32ApiEnvironment64::threadId() const noexcept {
    return threadId_;
}

void Win32ApiEnvironment64::setThreadId(std::uint32_t value) noexcept {
    threadId_ = value == 0U ? 1U : value;
}

void Win32ApiEnvironment64::setCommandLineAddress(std::uint64_t guestAddress) noexcept {
    commandLineAddress_ = guestAddress;
}

std::uint64_t Win32ApiEnvironment64::commandLineAddress() const noexcept {
    return commandLineAddress_;
}

std::uint64_t Win32ApiEnvironment64::elapsedMilliseconds() const noexcept {
    const auto elapsed = std::chrono::steady_clock::now() - startTime_;
    const auto milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    return milliseconds < 0 ? 0ULL : static_cast<std::uint64_t>(milliseconds);
}

std::uint64_t Win32ApiEnvironment64::queryPerformanceTicks() const noexcept {
    const auto elapsed = std::chrono::steady_clock::now() - startTime_;
    const auto nanoseconds =
        std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
    return nanoseconds < 0 ? 0ULL : static_cast<std::uint64_t>(nanoseconds);
}

std::uint64_t Win32ApiEnvironment64::systemTimeAsFileTime() noexcept {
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

Win32ApiInstallResult64 registerCoreWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    Memory64& memory,
    Win32ApiEnvironment64& environment,
    std::uint64_t thunkBase,
    std::size_t failAfterRegistrationForTesting,
    const GuestMemoryManager64* memoryManager) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;

    if ((thunkBase % kThunkStride) != 0U ||
        thunkBase == 0U || thunkBase > kMaximumUserAddress ||
        kThunkBytes > (kMaximumUserAddress + 1U) - thunkBase) {
        result.error = "x64 Win32 API thunk range is invalid or unaligned";
        return result;
    }

    constexpr std::array<const char*, kCoreWin32Api64Count> kNames{
        "GetLastError",
        "SetLastError",
        "GetTickCount",
        "GetTickCount64",
        "GetCurrentProcessId",
        "GetCurrentThreadId",
        "IsDebuggerPresent",
        "QueryPerformanceCounter",
        "QueryPerformanceFrequency",
        "GetSystemInfo",
        "GetNativeSystemInfo",
        "VirtualQuery",
        "GetCommandLineW",
        "GetSystemTimeAsFileTime",
        "GetCurrentProcess",
        "GetOEMCP",
        "GetLargePageMinimum",
        "GetVersion",
        "IsProcessorFeaturePresent",
        "LocalFileTimeToFileTime",
        "FileTimeToDosDateTime",
        "DosDateTimeToFileTime",
        "FileTimeToLocalFileTime",
        "FileTimeToSystemTime",
        "CompareFileTime"
    };
    for (std::size_t index = 0U; index < kNames.size(); ++index) {
        const auto address = thunkBase +
            static_cast<std::uint64_t>(index) * kThunkStride;
        pe::ImportedSymbol symbol{};
        symbol.name = kNames[index];
        if (dispatcher.hasHandler(address) ||
            registry.resolve("kernel32.dll", symbol).status ==
                ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status ==
                ApiLookupStatus::found) {
            result.error = "An x64 core Win32 API name or thunk is already registered";
            return result;
        }
    }

    const cpu::MemoryPermissions64 writable{true, true, false};
    const cpu::MemoryPermissions64 executable{true, false, true};
    if (!memory.map(thunkBase, static_cast<std::size_t>(kThunkBytes),
                    writable)) {
        result.error = "Could not map the x64 Win32 API thunk range";
        return result;
    }

    struct ThunkMappingGuard {
        Memory64& memory;
        std::uint64_t base;
        std::size_t size;
        bool active{true};
        ~ThunkMappingGuard() {
            if (active) static_cast<void>(memory.unmap(base, size));
        }
    } mappingGuard{memory, thunkBase, static_cast<std::size_t>(kThunkBytes)};

    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(kThunkBytes), 0x90U);
    for (std::size_t index = 0U; index < kNames.size(); ++index) {
        const auto offset = index * static_cast<std::size_t>(kThunkStride);
        bytes[offset] = 0x0FU;
        bytes[offset + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, bytes) ||
        !memory.protect(thunkBase, static_cast<std::size_t>(kThunkBytes),
                        executable)) {
        result.error = "Could not initialize executable x64 API thunk slots";
        return result;
    }

    const std::array<ApiDefinition64, kCoreWin32Api64Count> definitions{{
        {"GetLastError", [&environment](CpuState64& state, Memory64&) {
            setReturnValue(state, environment.lastError());
            return true;
        }},
        {"SetLastError", [&environment](CpuState64& state, Memory64&) {
            environment.setLastError(static_cast<std::uint32_t>(argument(state, 0U)));
            return true;
        }},
        {"GetTickCount", [&environment](CpuState64& state, Memory64&) {
            setReturnValue(state, environment.elapsedMilliseconds() & 0xFFFFFFFFULL);
            return true;
        }},
        {"GetTickCount64", [&environment](CpuState64& state, Memory64&) {
            setReturnValue(state, environment.elapsedMilliseconds());
            return true;
        }},
        {"GetCurrentProcessId", [&environment](CpuState64& state, Memory64&) {
            setReturnValue(state, environment.processId());
            return true;
        }},
        {"GetCurrentThreadId", [&environment](CpuState64& state, Memory64&) {
            setReturnValue(state, environment.threadId());
            return true;
        }},
        {"IsDebuggerPresent", [](CpuState64& state, Memory64&) {
            setReturnValue(state, 0U);
            return true;
        }},
        {"QueryPerformanceCounter", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto output = argument(state, 0U);
            if (output == 0U ||
                !guestMemory.write64(output, environment.queryPerformanceTicks())) {
                environment.setLastError(kWin32ErrorInvalidParameter64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
            return true;
        }},
        {"QueryPerformanceFrequency", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto output = argument(state, 0U);
            if (output == 0U ||
                !guestMemory.write64(output, kPerformanceFrequency)) {
                environment.setLastError(kWin32ErrorInvalidParameter64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
            return true;
        }},
        {"GetSystemInfo", [&environment](CpuState64& state, Memory64& guestMemory) {
            if (!writeX64SystemInfo(guestMemory, argument(state, 0U))) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 0U);
            return true;
        }},
        {"GetNativeSystemInfo", [&environment](CpuState64& state, Memory64& guestMemory) {
            if (!writeX64SystemInfo(guestMemory, argument(state, 0U))) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 0U);
            return true;
        }},
        {"VirtualQuery", [&environment, memoryManager](CpuState64& state, Memory64& guestMemory) {
            constexpr std::uint64_t kMemoryBasicInformationSize = 48U;
            const auto address = argument(state, 0U);
            const auto output = argument(state, 1U);
            const auto outputSize = argument(state, 2U);
            if (output == 0U || outputSize < kMemoryBasicInformationSize ||
                !guestMemory.canWrite(output,
                    static_cast<std::size_t>(kMemoryBasicInformationSize))) {
                environment.setLastError(
                    output == 0U || !guestMemory.canWrite(
                        output, static_cast<std::size_t>(kMemoryBasicInformationSize))
                        ? kWin32ErrorNoAccess64
                        : kWin32ErrorInvalidParameter64);
                setReturnValue(state, 0U);
                return true;
            }
            cpu::MemoryRegionInfo64 region{};
            bool mapped = false;
            if (!guestMemory.queryAddressSpace(address, region, mapped)) {
                environment.setLastError(kWin32ErrorInvalidParameter64);
                setReturnValue(state, 0U);
                return true;
            }
            GuestMemoryInformation64 allocation{};
            const bool trackedAllocation = memoryManager != nullptr &&
                memoryManager->queryAllocationInformation(address, allocation);
            const bool written = trackedAllocation
                ? writeMemoryBasicInformation64(guestMemory, output, allocation)
                : writeMemoryBasicInformation64(guestMemory, output, region, mapped);
            if (!written) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, kMemoryBasicInformationSize);
            return true;
        }},
        {"GetCommandLineW", [&environment](CpuState64& state, Memory64&) {
            setReturnValue(state, environment.commandLineAddress());
            return true;
        }},
        {"GetSystemTimeAsFileTime", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto output = argument(state, 0U);
            if (output == 0U ||
                !guestMemory.write64(output, Win32ApiEnvironment64::systemTimeAsFileTime())) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 0U);
            return true;
        }},
        {"GetCurrentProcess", [](CpuState64& state, Memory64&) {
            setReturnValue(state, 0xFFFFFFFFFFFFFFFFULL);
            return true;
        }},
        {"GetOEMCP", [](CpuState64& state, Memory64&) {
            setReturnValue(state, 437U);
            return true;
        }},
        {"GetLargePageMinimum", [](CpuState64& state, Memory64&) {
            setReturnValue(state, 0U);
            return true;
        }},
        {"GetVersion", [](CpuState64& state, Memory64&) {
            setReturnValue(state, kWindows10Version19045);
            return true;
        }},
        {"IsProcessorFeaturePresent", [](CpuState64& state, Memory64&) {
            const auto feature = argument(state, 0U);
            const bool supported = feature == 6U || feature == 10U;
            setReturnValue(state, supported ? 1U : 0U);
            return true;
        }},
        {"LocalFileTimeToFileTime", [&environment](CpuState64& state, Memory64& guestMemory) {
            std::uint64_t value = 0U;
            const auto input = argument(state, 0U);
            const auto output = argument(state, 1U);
            if (input == 0U || output == 0U ||
                !guestMemory.read64(input, value) ||
                !guestMemory.write64(output, value)) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
            return true;
        }},
        {"FileTimeToDosDateTime", [&environment](CpuState64& state, Memory64& guestMemory) {
            std::uint64_t value = 0U;
            FileTimeSystemFields64 fields{};
            const auto input = argument(state, 0U);
            const auto dateOutput = argument(state, 1U);
            const auto timeOutput = argument(state, 2U);
            if (input == 0U || dateOutput == 0U || timeOutput == 0U ||
                !guestMemory.read64(input, value)) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            if (!decodeFileTime64(value, fields) ||
                fields.year < 1980U || fields.year > 2107U) {
                environment.setLastError(kWin32ErrorInvalidParameter64);
                setReturnValue(state, 0U);
                return true;
            }
            const auto dosDate = static_cast<std::uint16_t>(
                ((fields.year - 1980U) << 9U) |
                (fields.month << 5U) | fields.day);
            const auto dosTime = static_cast<std::uint16_t>(
                (fields.hour << 11U) | (fields.minute << 5U) |
                (fields.second / 2U));
            if (!writeWord64(guestMemory, dateOutput, dosDate) ||
                !writeWord64(guestMemory, timeOutput, dosTime)) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
            return true;
        }},
        {"DosDateTimeToFileTime", [&environment](CpuState64& state, Memory64& guestMemory) {
            const auto output = argument(state, 2U);
            std::uint64_t value = 0U;
            if (output == 0U ||
                !encodeDosDateTime64(
                    static_cast<std::uint16_t>(argument(state, 0U)),
                    static_cast<std::uint16_t>(argument(state, 1U)), value)) {
                environment.setLastError(kWin32ErrorInvalidParameter64);
                setReturnValue(state, 0U);
                return true;
            }
            if (!guestMemory.write64(output, value)) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
            return true;
        }},
        {"FileTimeToLocalFileTime", [&environment](CpuState64& state, Memory64& guestMemory) {
            std::uint64_t value = 0U;
            const auto input = argument(state, 0U);
            const auto output = argument(state, 1U);
            if (input == 0U || output == 0U ||
                !guestMemory.read64(input, value) ||
                !guestMemory.write64(output, value)) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
            return true;
        }},
        {"FileTimeToSystemTime", [&environment](CpuState64& state, Memory64& guestMemory) {
            std::uint64_t value = 0U;
            FileTimeSystemFields64 fields{};
            const auto input = argument(state, 0U);
            const auto output = argument(state, 1U);
            if (input == 0U || output == 0U ||
                !guestMemory.read64(input, value)) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            if (!decodeFileTime64(value, fields)) {
                environment.setLastError(kWin32ErrorInvalidParameter64);
                setReturnValue(state, 0U);
                return true;
            }
            const std::array<std::uint16_t, 8U> words{
                fields.year, fields.month, fields.dayOfWeek, fields.day,
                fields.hour, fields.minute, fields.second, fields.milliseconds};
            for (std::size_t index = 0U; index < words.size(); ++index) {
                if (!writeWord64(guestMemory, output + index * 2U, words[index])) {
                    environment.setLastError(kWin32ErrorNoAccess64);
                    setReturnValue(state, 0U);
                    return true;
                }
            }
            setReturnValue(state, 1U);
            return true;
        }},
        {"CompareFileTime", [&environment](CpuState64& state, Memory64& guestMemory) {
            std::uint64_t first = 0U, second = 0U;
            if (argument(state, 0U) == 0U || argument(state, 1U) == 0U ||
                !guestMemory.read64(argument(state, 0U), first) ||
                !guestMemory.read64(argument(state, 1U), second)) {
                environment.setLastError(kWin32ErrorNoAccess64);
                setReturnValue(state, 0U);
                return true;
            }
            const auto comparison = first < second ? -1 : first > second ? 1 : 0;
            setReturnValue(state, static_cast<std::uint64_t>(
                static_cast<std::int64_t>(comparison)));
            return true;
        }}
    }};

    const bool hadKernel32 = registry.hasModule("kernel32.dll");
    const bool hadKernelbase = registry.hasModule("kernelbase.dll");
    std::array<bool, kCoreWin32Api64Count> dispatcherAdded{};
    std::array<bool, kCoreWin32Api64Count> kernel32Added{};
    std::array<bool, kCoreWin32Api64Count> kernelbaseAdded{};
    const auto rollback = [&]() {
        for (std::size_t index = 0U; index < definitions.size(); ++index) {
            const auto address = thunkBase +
                static_cast<std::uint64_t>(index) * kThunkStride;
            const auto& definition = definitions[index];
            if (dispatcherAdded[index]) {
                static_cast<void>(dispatcher.unregisterHandler(address));
            }
            if (kernel32Added[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernel32.dll", definition.name, address));
            }
            if (kernelbaseAdded[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernelbase.dll", definition.name, address));
            }
        }
        if (!hadKernel32) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernel32.dll"));
        }
        if (!hadKernelbase) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernelbase.dll"));
        }
        static_cast<void>(memory.unmap(
            thunkBase, static_cast<std::size_t>(kThunkBytes)));
        mappingGuard.active = false;
    };

    std::size_t registrationStep = 0U;
    const auto injectFailure = [&]() {
        if (registrationStep++ == failAfterRegistrationForTesting) throw std::bad_alloc{};
    };
    try {
        for (std::size_t index = 0U; index < definitions.size(); ++index) {
            const auto address = thunkBase +
                static_cast<std::uint64_t>(index) * kThunkStride;
            const auto& definition = definitions[index];
            injectFailure();
            dispatcherAdded[index] =
                dispatcher.registerHandler(address, definition.handler);
            if (!dispatcherAdded[index]) throw 0;
            injectFailure();
            kernel32Added[index] =
                registry.registerFunction("kernel32.dll", definition.name, address);
            if (!kernel32Added[index]) throw 0;
            injectFailure();
            kernelbaseAdded[index] =
                registry.registerFunction("kernelbase.dll", definition.name, address);
            if (!kernelbaseAdded[index]) throw 0;
        }
    } catch (...) {
        rollback();
        result.error =
            "Could not register x64 core Win32 API handlers; partial registrations were rolled back";
        return result;
    }

    mappingGuard.active = false;
    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
