#include "wincompat/runtime/Win32ThreadApi64.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <vector>

namespace wincompat::runtime {
namespace {

constexpr std::uint64_t kThunkStride = 16U;
constexpr std::uint64_t kThunkBytes =
    static_cast<std::uint64_t>(kThreadWin32Api64Count) * kThunkStride;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;
constexpr std::uint32_t kErrorNoAccess = 998U;
constexpr std::uint32_t kErrorNotEnoughMemory = 8U;
constexpr std::uint32_t kErrorInvalidHandle = 6U;
constexpr std::uint32_t kErrorInvalidParameter = 87U;
constexpr std::uint32_t kWaitObject0 = 0U;
constexpr std::uint32_t kWaitTimeout = 258U;
constexpr std::uint32_t kWaitFailed = 0xFFFFFFFFU;

using cpu::CpuState64;
using cpu::Memory64;
using cpu::Register64;

std::uint64_t arg(const CpuState64& state, Register64 reg) noexcept {
    return state.registers[cpu::registerIndex(reg)];
}
void ret(CpuState64& state, std::uint64_t value) noexcept {
    state.registers[cpu::registerIndex(Register64::rax)] = value;
}
bool write32(Memory64& memory, std::uint64_t address, std::uint32_t value) noexcept {
    const std::array<std::uint8_t, 4U> bytes{
        static_cast<std::uint8_t>(value),
        static_cast<std::uint8_t>(value >> 8U),
        static_cast<std::uint8_t>(value >> 16U),
        static_cast<std::uint8_t>(value >> 24U)
    };
    return memory.writeBytes(address, bytes);
}

bool stackArg(const CpuState64& state, Memory64& memory,
              std::uint64_t offset, std::uint64_t& value) noexcept {
    const auto rsp = arg(state, Register64::rsp);
    if (rsp > std::numeric_limits<std::uint64_t>::max() - offset) return false;
    return memory.read64(rsp + offset, value);
}

} // namespace

Win32ApiInstallResult64 registerThreadWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestThreadScheduler64& scheduler,
    std::uint64_t thunkBase) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    if (!scheduler.valid() || (thunkBase % kThunkStride) != 0U ||
        thunkBase == 0U || thunkBase > kMaximumUserAddress ||
        kThunkBytes > (kMaximumUserAddress + 1U) - thunkBase) {
        result.error = "x64 thread API scheduler or thunk range is invalid";
        return result;
    }

    constexpr std::array<const char*, kThreadWin32Api64Count> names{
        "CreateThread", "GetExitCodeThread", "CloseHandle",
        "WaitForSingleObject", "ExitThread"
    };
    for (std::size_t i = 0U; i < names.size(); ++i) {
        pe::ImportedSymbol symbol{};
        symbol.name = names[i];
        const auto address = thunkBase + i * kThunkStride;
        if (dispatcher.hasHandler(address) ||
            registry.resolve("kernel32.dll", symbol).status == ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status == ApiLookupStatus::found) {
            result.error = "An x64 thread API name or thunk is already registered";
            return result;
        }
    }
    if (!memory.map(thunkBase, static_cast<std::size_t>(kThunkBytes),
                    {true, true, false})) {
        result.error = "Could not map x64 thread API thunk slots";
        return result;
    }
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(kThunkBytes), 0x90U);
    for (std::size_t i = 0U; i < names.size(); ++i) {
        bytes[i * kThunkStride] = 0x0FU;
        bytes[i * kThunkStride + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, bytes) ||
        !memory.protect(thunkBase, bytes.size(), {true, false, true})) {
        static_cast<void>(memory.unmap(thunkBase, bytes.size()));
        result.error = "Could not initialize x64 thread API thunks";
        return result;
    }

    scheduler.setCurrentThreadContextChangedCallback(
        [&environment, &memory](std::uint32_t id, std::uint64_t gsBase) {
            environment.setThreadId(id);
            // The x64 TEB stores LastErrorValue at GS:[0x68]. Worker TEBs
            // are created by the TLS lifecycle adapter before they are run.
            if (gsBase != 0U && gsBase <=
                    std::numeric_limits<std::uint64_t>::max() - 0x68U) {
                static_cast<void>(environment.bindThreadLastErrorSlot(
                    id, memory, gsBase + 0x68U));
            }
        });

    const std::array<GuestApiHandler64, 3U> handlers{{
        [&scheduler, &environment](CpuState64& state, Memory64& guestMemory) {
            const auto security = arg(state, Register64::rcx);
            const auto stackSize = arg(state, Register64::rdx);
            const auto start = arg(state, Register64::r8);
            const auto parameter = arg(state, Register64::r9);
            std::uint64_t flags = 0U, threadIdAddress = 0U;
            if (!stackArg(state, guestMemory, 0x28U, flags) ||
                !stackArg(state, guestMemory, 0x30U, threadIdAddress) ||
                security != 0U || flags != 0U ||
                (threadIdAddress != 0U &&
                 !guestMemory.canWrite(threadIdAddress, sizeof(std::uint32_t)))) {
                environment.setLastError(threadIdAddress != 0U &&
                    !guestMemory.canWrite(threadIdAddress, sizeof(std::uint32_t))
                    ? kErrorNoAccess : kWin32ErrorInvalidParameter64);
                ret(state, 0U);
                return true;
            }
            std::uint32_t handle = 0U, error = 0U;
            if (!scheduler.createThread(start, parameter, handle, error, stackSize)) {
                environment.setLastError(error == 0U ? kErrorNotEnoughMemory : error);
                ret(state, 0U);
                return true;
            }
            if (threadIdAddress != 0U &&
                !write32(guestMemory, threadIdAddress, handle)) {
                static_cast<void>(scheduler.closeThread(handle, error));
                environment.setLastError(kErrorNoAccess);
                ret(state, 0U);
                return true;
            }
            ret(state, handle);
            return true;
        },
        [&scheduler, &environment](CpuState64& state, Memory64& guestMemory) {
            const auto rawHandle = arg(state, Register64::rcx);
            const auto output = arg(state, Register64::rdx);
            if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(state, 0U);
                return true;
            }
            const auto handle = static_cast<std::uint32_t>(rawHandle);
            if (output == 0U || !guestMemory.canWrite(output, sizeof(std::uint32_t))) {
                environment.setLastError(kErrorNoAccess);
                ret(state, 0U);
                return true;
            }
            GuestThreadInfo64 info{};
            std::uint32_t error = 0U;
            if (!scheduler.getThreadInfo(handle, info, error)) {
                environment.setLastError(error);
                ret(state, 0U);
                return true;
            }
            if (!write32(guestMemory, output, info.exitCode)) {
                environment.setLastError(kErrorNoAccess);
                ret(state, 0U);
                return true;
            }
            ret(state, 1U);
            return true;
        },
        [&scheduler, &environment](CpuState64& state, Memory64&) {
            const auto rawHandle = arg(state, Register64::rcx);
            if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(state, 0U);
                return true;
            }
            const auto handle = static_cast<std::uint32_t>(rawHandle);
            std::uint32_t error = 0U;
            if (!scheduler.closeThread(handle, error)) {
                environment.setLastError(error);
                ret(state, 0U);
                return true;
            }
            ret(state, 1U);
            return true;
        }
    }};

    const auto waitAddress = thunkBase + 3U * kThunkStride;
    const bool waitRegistered = dispatcher.registerYieldHandler(
        waitAddress,
        [&scheduler, &environment](CpuState64& state, Memory64&, bool& shouldYield) {
            shouldYield = false;
            const auto rawHandle = arg(state, Register64::rcx);
            const auto timeout = static_cast<std::uint32_t>(arg(state, Register64::rdx));
            if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(state, kWaitFailed);
                return true;
            }
            GuestThreadInfo64 targetInfo{};
            std::uint32_t targetError = 0U;
            if (!scheduler.getThreadInfo(static_cast<std::uint32_t>(rawHandle),
                                         targetInfo, targetError)) {
                environment.setLastError(kErrorInvalidHandle);
                ret(state, kWaitFailed);
                return true;
            }
            if (targetInfo.state == GuestThreadState64::terminated ||
                targetInfo.state == GuestThreadState64::failed) {
                ret(state, kWaitObject0);
                return true;
            }
            const auto waitResult = scheduler.currentThreadId() == scheduler.primaryThreadId()
                ? scheduler.waitPrimaryThreadOn(
                    static_cast<std::uint32_t>(rawHandle), timeout)
                : scheduler.waitThreadOn(
                    scheduler.currentThreadId(), static_cast<std::uint32_t>(rawHandle), timeout);
            switch (waitResult) {
            case GuestThreadWaitResult64::blocked:
                ret(state, kWaitFailed); // Replaced with the stored wait result on wake.
                shouldYield = true;
                return true;
            case GuestThreadWaitResult64::alreadyCompleted:
                ret(state, kWaitObject0);
                return true;
            case GuestThreadWaitResult64::timedOut:
                ret(state, kWaitTimeout);
                return true;
            case GuestThreadWaitResult64::invalidHandle:
                environment.setLastError(kErrorInvalidHandle);
                ret(state, kWaitFailed);
                return true;
            case GuestThreadWaitResult64::selfWait:
                environment.setLastError(kErrorInvalidParameter);
                ret(state, kWaitFailed);
                return true;
            }
            environment.setLastError(kErrorInvalidParameter);
            ret(state, kWaitFailed);
            return true;
        });

    const auto exitAddress = thunkBase + 4U * kThunkStride;
    const bool exitRegistered = dispatcher.registerThreadExitHandler(
        exitAddress,
        [](CpuState64& state, Memory64&) {
            ret(state, static_cast<std::uint32_t>(arg(state, Register64::rcx)));
            return true;
        });

    for (std::size_t i = 0U; i < handlers.size(); ++i) {
        const auto address = thunkBase + i * kThunkStride;
        if (!dispatcher.registerHandler(address, handlers[i]) ||
            !registry.registerFunction("kernel32.dll", names[i], address) ||
            !registry.registerFunction("kernelbase.dll", names[i], address)) {
            result.error = "Could not register an x64 thread API handler";
            return result;
        }
    }
    if (!waitRegistered ||
        !registry.registerFunction("kernel32.dll", names[3U], waitAddress) ||
        !registry.registerFunction("kernelbase.dll", names[3U], waitAddress) ||
        !exitRegistered ||
        !registry.registerFunction("kernel32.dll", names[4U], exitAddress) ||
        !registry.registerFunction("kernelbase.dll", names[4U], exitAddress)) {
        result.error = "Could not register an x64 wait or exit API handler";
        return result;
    }
    result.success = true;
    result.apiCount = kThreadWin32Api64Count;
    return result;
}

} // namespace wincompat::runtime
