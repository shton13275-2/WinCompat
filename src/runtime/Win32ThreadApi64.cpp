#include "wincompat/runtime/Win32ThreadApi64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <new>
#include <utility>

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

namespace {

Win32ApiInstallResult64 registerThreadWin32Apis64Impl(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestThreadSchedulerProvider64 schedulerProvider,
    bool requireReadyScheduler,
    std::uint64_t thunkBase,
    std::size_t failAfterRegistrationForTesting,
    VirtualFileSystem* fileSystem) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    auto* scheduler = schedulerProvider ? schedulerProvider() : nullptr;
    if (!schedulerProvider || (requireReadyScheduler &&
         (scheduler == nullptr || !scheduler->valid())) ||
        (thunkBase % kThunkStride) != 0U ||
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
    struct ThunkMappingGuard {
        Memory64& memory;
        std::uint64_t base;
        std::size_t size;
        bool active{true};
        ~ThunkMappingGuard() {
            if (active) {
                static_cast<void>(memory.unmap(base, size));
            }
        }
    } mappingGuard{memory, thunkBase, static_cast<std::size_t>(kThunkBytes)};
    std::array<std::uint8_t, static_cast<std::size_t>(kThunkBytes)> bytes{};
    bytes.fill(0x90U);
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

    const std::array<GuestApiHandler64, 3U> handlers{{
        [schedulerProvider, &environment](CpuState64& state, Memory64& guestMemory) {
            auto* scheduler = schedulerProvider ? schedulerProvider() : nullptr;
            if (scheduler == nullptr || !scheduler->valid()) {
                environment.setLastError(kErrorInvalidParameter);
                ret(state, 0U);
                return true;
            }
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
            if (!scheduler->createThread(start, parameter, handle, error, stackSize)) {
                environment.setLastError(error == 0U ? kErrorNotEnoughMemory : error);
                ret(state, 0U);
                return true;
            }
            if (threadIdAddress != 0U &&
                !write32(guestMemory, threadIdAddress, handle)) {
                static_cast<void>(scheduler->closeThread(handle, error));
                environment.setLastError(kErrorNoAccess);
                ret(state, 0U);
                return true;
            }
            ret(state, handle);
            return true;
        },
        [schedulerProvider, &environment](CpuState64& state, Memory64& guestMemory) {
            auto* scheduler = schedulerProvider ? schedulerProvider() : nullptr;
            if (scheduler == nullptr || !scheduler->valid()) {
                environment.setLastError(kErrorInvalidParameter);
                ret(state, 0U);
                return true;
            }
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
            if (!scheduler->getThreadInfo(handle, info, error)) {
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
        [schedulerProvider, fileSystem, &environment](CpuState64& state, Memory64&) {
            auto* scheduler = schedulerProvider ? schedulerProvider() : nullptr;
            const auto rawHandle = arg(state, Register64::rcx);
            if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
                environment.setLastError(kErrorInvalidHandle);
                ret(state, 0U);
                return true;
            }
            const auto handle = static_cast<std::uint32_t>(rawHandle);
            std::uint32_t error = 0U;
            bool closed = fileSystem != nullptr &&
                fileSystem->closeHandle(handle, error);
            if (!closed && scheduler != nullptr && scheduler->valid()) {
                closed = scheduler->closeThread(handle, error);
            }
            if (!closed) {
                environment.setLastError(error);
                ret(state, 0U);
                return true;
            }
            ret(state, 1U);
            return true;
        }
    }};

    const auto waitAddress = thunkBase + 3U * kThunkStride;
    const auto exitAddress = thunkBase + 4U * kThunkStride;
    const bool hadKernel32 = registry.hasModule("kernel32.dll");
    const bool hadKernelbase = registry.hasModule("kernelbase.dll");
    std::array<bool, kThreadWin32Api64Count> dispatcherAdded{};
    std::array<bool, kThreadWin32Api64Count> kernel32Added{};
    std::array<bool, kThreadWin32Api64Count> kernelbaseAdded{};
    const auto rollback = [&]() {
        for (std::size_t i = 0U; i < names.size(); ++i) {
            const auto address = thunkBase + i * kThunkStride;
            if (dispatcherAdded[i]) {
                static_cast<void>(dispatcher.unregisterHandler(address));
            }
            if (kernel32Added[i]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernel32.dll", names[i], address));
            }
            if (kernelbaseAdded[i]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernelbase.dll", names[i], address));
            }
        }
        if (!hadKernel32) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernel32.dll"));
        }
        if (!hadKernelbase) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernelbase.dll"));
        }
        static_cast<void>(memory.unmap(thunkBase, static_cast<std::size_t>(kThunkBytes)));
    };

    bool waitRegistered = false;
    bool exitRegistered = false;
    std::size_t registrationStep = 0U;
    const auto injectFailure = [&]() {
        if (registrationStep++ == failAfterRegistrationForTesting) throw std::bad_alloc{};
    };
    try {
        injectFailure();
        waitRegistered = dispatcher.registerYieldHandler(
            waitAddress,
            [schedulerProvider, &environment](CpuState64& state, Memory64&, bool& shouldYield) {
                shouldYield = false;
                auto* scheduler = schedulerProvider ? schedulerProvider() : nullptr;
                if (scheduler == nullptr || !scheduler->valid()) {
                    environment.setLastError(kErrorInvalidParameter);
                    ret(state, kWaitFailed);
                    return true;
                }
                const auto rawHandle = arg(state, Register64::rcx);
                const auto timeout = static_cast<std::uint32_t>(arg(state, Register64::rdx));
                if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
                    environment.setLastError(kErrorInvalidHandle);
                    ret(state, kWaitFailed);
                    return true;
                }
                GuestThreadInfo64 targetInfo{};
                std::uint32_t targetError = 0U;
                if (!scheduler->getThreadInfo(static_cast<std::uint32_t>(rawHandle),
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
                const auto waitResult = scheduler->currentThreadId() == scheduler->primaryThreadId()
                    ? scheduler->waitPrimaryThreadOn(
                        static_cast<std::uint32_t>(rawHandle), timeout)
                    : scheduler->waitThreadOn(
                        scheduler->currentThreadId(), static_cast<std::uint32_t>(rawHandle), timeout);
                switch (waitResult) {
                case GuestThreadWaitResult64::blocked:
                    ret(state, kWaitFailed);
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
        dispatcherAdded[3U] = waitRegistered;
        injectFailure();
        exitRegistered = dispatcher.registerThreadExitHandler(
            exitAddress,
            [](CpuState64& state, Memory64&) {
                ret(state, static_cast<std::uint32_t>(arg(state, Register64::rcx)));
                return true;
            });
        dispatcherAdded[4U] = exitRegistered;

        for (std::size_t i = 0U; i < handlers.size(); ++i) {
            const auto address = thunkBase + i * kThunkStride;
            injectFailure();
            dispatcherAdded[i] = dispatcher.registerHandler(address, handlers[i]);
            if (!dispatcherAdded[i]) throw 0;
        }
        if (!waitRegistered || !exitRegistered) throw 0;

        for (std::size_t i = 0U; i < names.size(); ++i) {
            const auto address = thunkBase + i * kThunkStride;
            injectFailure();
            kernel32Added[i] = registry.registerFunction("kernel32.dll", names[i], address);
            if (!kernel32Added[i]) throw 0;
            injectFailure();
            kernelbaseAdded[i] = registry.registerFunction("kernelbase.dll", names[i], address);
            if (!kernelbaseAdded[i]) throw 0;
        }
        if (auto* readyScheduler = schedulerProvider
                ? schedulerProvider() : nullptr) {
            readyScheduler->setCurrentThreadContextChangedCallback(
                [&environment, &memory](std::uint32_t id, std::uint64_t gsBase) {
                    environment.setThreadId(id);
                    static_cast<void>(environment.bindThreadTebLastErrorSlot(
                        id, memory, gsBase));
                });
        }
    } catch (...) {
        rollback();
        result.error = "Could not register x64 thread API handlers; partial registrations were rolled back";
        return result;
    }

    mappingGuard.active = false;
    result.success = true;
    result.apiCount = kThreadWin32Api64Count;
    return result;
}

} // namespace

Win32ApiInstallResult64 registerThreadWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestThreadScheduler64& scheduler,
    std::uint64_t thunkBase,
    std::size_t failAfterRegistrationForTesting,
    VirtualFileSystem* fileSystem) {
    return registerThreadWin32Apis64Impl(
        registry, dispatcher, memory, environment,
        [&scheduler]() { return &scheduler; }, true, thunkBase,
        failAfterRegistrationForTesting, fileSystem);
}

Win32ApiInstallResult64 registerThreadWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestThreadSchedulerProvider64 schedulerProvider,
    std::uint64_t thunkBase,
    std::size_t failAfterRegistrationForTesting,
    VirtualFileSystem* fileSystem) {
    return registerThreadWin32Apis64Impl(
        registry, dispatcher, memory, environment,
        std::move(schedulerProvider), false, thunkBase,
        failAfterRegistrationForTesting, fileSystem);
}

} // namespace wincompat::runtime
