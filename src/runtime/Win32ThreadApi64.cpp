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
        "CreateThread", "GetExitCodeThread", "CloseHandle", "ExitThread"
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

    scheduler.setCurrentThreadChangedCallback(
        [&environment](std::uint32_t id) { environment.setThreadId(id); });

    const std::array<GuestApiHandler64, kThreadWin32Api64Count> handlers{{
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
            const auto handle = static_cast<std::uint32_t>(arg(state, Register64::rcx));
            const auto output = arg(state, Register64::rdx);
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
            const auto handle = static_cast<std::uint32_t>(arg(state, Register64::rcx));
            std::uint32_t error = 0U;
            if (!scheduler.closeThread(handle, error)) {
                environment.setLastError(error);
                ret(state, 0U);
                return true;
            }
            ret(state, 1U);
            return true;
        },
        [](CpuState64& state, Memory64&) {
            ret(state, static_cast<std::uint32_t>(arg(state, Register64::rcx)));
            return true;
        }
    }};

    for (std::size_t i = 0U; i < handlers.size(); ++i) {
        const auto address = thunkBase + i * kThunkStride;
        const bool handlerRegistered = i == 3U
            ? dispatcher.registerThreadExitHandler(address, handlers[i])
            : dispatcher.registerHandler(address, handlers[i]);
        if (!handlerRegistered ||
            !registry.registerFunction("kernel32.dll", names[i], address) ||
            !registry.registerFunction("kernelbase.dll", names[i], address)) {
            result.error = "Could not register an x64 thread API handler";
            return result;
        }
    }
    result.success = true;
    result.apiCount = handlers.size();
    return result;
}

} // namespace wincompat::runtime
