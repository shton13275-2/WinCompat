#include "wincompat/runtime/Win32ThreadApi.hpp"
#include "wincompat/runtime/Win32ProcessApi.hpp"
#include "wincompat/runtime/Win32SyncObjects.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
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
    static_cast<std::uint32_t>(kThreadWin32ApiCount) * kThunkStride;
constexpr std::uint64_t kWaitInstructionBudget = 1000000ULL;

void setEax(CpuState32& state, std::uint32_t value) noexcept {
    state.registers[static_cast<std::size_t>(Register32::eax)] = value;
}

bool readArgument(const Memory32& memory,
                  const Stack32& stack,
                  std::size_t index,
                  std::uint32_t& value) noexcept {
    const auto address = static_cast<std::uint64_t>(stack.stackPointer()) +
        4ULL + (static_cast<std::uint64_t>(index) * 4ULL);
    return address <= std::numeric_limits<std::uint32_t>::max() &&
        memory.read32(static_cast<std::uint32_t>(address), value);
}

template <typename Condition>
bool runWaitForCondition(
    GuestThreadScheduler32& scheduler,
    std::uint32_t timeoutMilliseconds,
    const Condition& condition,
    bool& conditionSatisfied) {
    if (timeoutMilliseconds == kGuestInfiniteWait) {
        return scheduler.runUntilCondition(
            condition, kWaitInstructionBudget, conditionSatisfied);
    }
    return scheduler.runUntilConditionFor(
        condition, timeoutMilliseconds,
        kWaitInstructionBudget, conditionSatisfied);
}

struct Definition {
    const char* name;
    std::uint32_t cleanup;
    GuestApiHandler handler;
    bool terminatesThread{false};
};

} // namespace

Win32ApiInstallResult registerThreadWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestThreadScheduler32& scheduler,
    std::uint32_t thunkBase,
    GuestSyncObjectManager* syncObjects,
    GuestProcessManager32* processManager) {
    Win32ApiInstallResult result{};
    result.thunkBase = thunkBase;

    if (!scheduler.valid()) {
        result.error = "Thread APIs require a valid guest thread scheduler";
        return result;
    }
    if ((thunkBase % kThunkStride) != 0U ||
        static_cast<std::uint64_t>(thunkBase) + kThunkBytes >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        result.error = "Thread API thunk range is invalid or misaligned";
        return result;
    }

    constexpr std::array<const char*, kThreadWin32ApiCount> names{
        "CreateThread", "ExitThread", "GetExitCodeThread", "GetThreadId",
        "WaitForSingleObject", "WaitForSingleObjectEx",
        "WaitForMultipleObjects", "WaitForMultipleObjectsEx",
        "SwitchToThread", "Sleep", "QueueUserAPC", "SleepEx",
        "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            result.error = "A thread API thunk address is already registered";
            return result;
        }
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        if (registry.resolve("kernel32.dll", symbol).status ==
                ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status ==
                ApiLookupStatus::found) {
            result.error = "A thread API name is already registered";
            return result;
        }
    }

    if (!memory.map(
            thunkBase, kThunkBytes,
            MemoryPermissions{true, true, false})) {
        result.error = "Could not map thread API thunk slots";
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
        result.error = "Could not initialize thread API thunks";
        return result;
    }

    const auto createThread = [&scheduler, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t securityAttributes = 0U;
        std::uint32_t stackSize = 0U;
        std::uint32_t startAddress = 0U;
        std::uint32_t parameter = 0U;
        std::uint32_t creationFlags = 0U;
        std::uint32_t threadIdAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, securityAttributes) ||
            !readArgument(guestMemory, stack, 1U, stackSize) ||
            !readArgument(guestMemory, stack, 2U, startAddress) ||
            !readArgument(guestMemory, stack, 3U, parameter) ||
            !readArgument(guestMemory, stack, 4U, creationFlags) ||
            !readArgument(guestMemory, stack, 5U, threadIdAddress)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }

        // Security descriptors and CREATE_SUSPENDED are not modeled yet.
        if (securityAttributes != 0U || creationFlags != 0U ||
            (threadIdAddress != 0U &&
             !guestMemory.canWrite(threadIdAddress, sizeof(std::uint32_t)))) {
            environment.setLastError(
                threadIdAddress != 0U &&
                        !guestMemory.canWrite(
                            threadIdAddress, sizeof(std::uint32_t))
                    ? kThreadErrorNoAccess
                    : kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }

        std::uint32_t threadHandle = 0U;
        std::uint32_t error = 0U;
        if (!scheduler.createThread(
                startAddress, parameter, threadHandle, error, stackSize)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        if (threadIdAddress != 0U &&
            !guestMemory.write32(threadIdAddress, threadHandle)) {
            static_cast<void>(scheduler.closeThread(threadHandle, error));
            environment.setLastError(kThreadErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        setEax(state, threadHandle);
        return true;
    };

    const auto exitThread = [&scheduler, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t exitCode = 0U;
        if (!readArgument(guestMemory, stack, 0U, exitCode)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            return true;
        }
        // The primary thread is owned by the process runner, not this
        // child-thread scheduler, so it cannot yet be terminated here.
        if (scheduler.currentThreadId() == scheduler.primaryThreadId()) {
            environment.setLastError(kErrorNotSupported);
            return true;
        }
        setEax(state, exitCode);
        state.eip = kGuestThreadReturnAddress;
        return true;
    };

    const auto getExitCodeThread = [&scheduler, &environment, processManager](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t threadHandle = 0U;
        std::uint32_t exitCodeAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, threadHandle) ||
            !readArgument(guestMemory, stack, 1U, exitCodeAddress)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (exitCodeAddress == 0U ||
            !guestMemory.canWrite(exitCodeAddress, sizeof(std::uint32_t))) {
            environment.setLastError(kThreadErrorNoAccess);
            setEax(state, 0U);
            return true;
        }

        GuestThreadInfo32 info{};
        std::uint32_t error = 0U;
        if (!scheduler.getThreadInfo(threadHandle, info, error)) {
            if (processManager == nullptr ||
                !processManager->getChildExitCode(
                    threadHandle, info.exitCode, error)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
        }
        if (!guestMemory.write32(exitCodeAddress, info.exitCode)) {
            environment.setLastError(kThreadErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto getThreadId = [&scheduler, &environment, processManager](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t threadHandle = 0U;
        if (!readArgument(guestMemory, stack, 0U, threadHandle)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        GuestThreadInfo32 info{};
        std::uint32_t error = 0U;
        if (scheduler.getThreadInfo(threadHandle, info, error)) {
            setEax(state, info.threadId);
            return true;
        }
        std::uint32_t threadId = 0U;
        if (processManager != nullptr &&
            processManager->getChildThreadId(
                threadHandle, threadId, error)) {
            setEax(state, threadId);
            return true;
        }
        environment.setLastError(error);
        setEax(state, 0U);
        return true;
    };

    enum class WaitObjectKind {
        event,
        mutex,
        semaphore,
        thread,
        child
    };
    struct WaitObject {
        std::uint32_t handle{0U};
        WaitObjectKind kind{WaitObjectKind::thread};
    };

    const auto waitForSingleObjectImpl = [
        &scheduler, &environment, syncObjects, processManager](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack,
        bool extended) {
        std::uint32_t threadHandle = 0U;
        std::uint32_t timeout = 0U;
        std::uint32_t alertableValue = 0U;
        if (!readArgument(guestMemory, stack, 0U, threadHandle) ||
            !readArgument(guestMemory, stack, 1U, timeout) ||
            (extended && !readArgument(
                guestMemory, stack, 2U, alertableValue))) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, kWaitFailed);
            return true;
        }

        bool childThreadHandle = false;
        if (processManager != nullptr &&
            processManager->isChildHandle(threadHandle, childThreadHandle)) {
            static_cast<void>(childThreadHandle);
            if (extended && alertableValue != 0U) {
                bool childWaitFailed = false;
                std::uint32_t childWaitError = 0U;
                const auto childSignaled = [&]() {
                    bool signaled = false;
                    std::uint32_t error = 0U;
                    if (!processManager->waitForChild(
                            threadHandle, 0U, signaled, error)) {
                        childWaitFailed = true;
                        childWaitError = error;
                        return true;
                    }
                    return signaled;
                };
                bool conditionSatisfied = false;
                bool ioCompletion = false;
                if (!scheduler.runUntilConditionAlertableFor(
                        childSignaled, timeout, kWaitInstructionBudget, state,
                        const_cast<Stack32&>(stack), conditionSatisfied,
                        ioCompletion)) {
                    environment.setLastError(kErrorNotSupported);
                    setEax(state, kWaitFailed);
                    return true;
                }
                if (ioCompletion) {
                    setEax(state, kWaitIoCompletion);
                    return true;
                }
                if (childWaitFailed) {
                    environment.setLastError(childWaitError);
                    setEax(state, kWaitFailed);
                    return true;
                }
                setEax(state, conditionSatisfied
                    ? kWaitObject0 : kWaitTimeout);
                return true;
            }
            bool signaled = false;
            std::uint32_t error = 0U;
            if (!processManager->waitForChild(
                    threadHandle, timeout, signaled, error)) {
                environment.setLastError(error);
                setEax(state, kWaitFailed);
                return true;
            }
            setEax(state, signaled ? kWaitObject0 : kWaitTimeout);
            return true;
        }

        if (extended && alertableValue != 0U) {
            WaitObjectKind kind = WaitObjectKind::thread;
            if (syncObjects != nullptr &&
                syncObjects->isEventHandle(threadHandle)) {
                kind = WaitObjectKind::event;
            } else if (syncObjects != nullptr &&
                       syncObjects->isMutexHandle(threadHandle)) {
                kind = WaitObjectKind::mutex;
            } else if (syncObjects != nullptr &&
                       syncObjects->isSemaphoreHandle(threadHandle)) {
                kind = WaitObjectKind::semaphore;
            } else {
                GuestThreadInfo32 info{};
                std::uint32_t error = 0U;
                if (!scheduler.getThreadInfo(threadHandle, info, error)) {
                    environment.setLastError(error);
                    setEax(state, kWaitFailed);
                    return true;
                }
            }

            const auto waitingThreadId = environment.threadId();
            bool invalidHandle = false;
            const auto objectReady = [&]() {
                switch (kind) {
                case WaitObjectKind::event:
                    if (!syncObjects->isEventHandle(threadHandle)) {
                        invalidHandle = true;
                        return true;
                    }
                    return syncObjects->isSignaled(threadHandle);
                case WaitObjectKind::mutex:
                    if (!syncObjects->isMutexHandle(threadHandle)) {
                        invalidHandle = true;
                        return true;
                    }
                    return syncObjects->isMutexAvailable(
                        threadHandle, waitingThreadId);
                case WaitObjectKind::semaphore:
                    if (!syncObjects->isSemaphoreHandle(threadHandle)) {
                        invalidHandle = true;
                        return true;
                    }
                    return syncObjects->isSemaphoreAvailable(threadHandle);
                case WaitObjectKind::thread: {
                    GuestThreadInfo32 info{};
                    std::uint32_t error = 0U;
                    if (!scheduler.getThreadInfo(threadHandle, info, error)) {
                        invalidHandle = true;
                        return true;
                    }
                    return info.state == GuestThreadState32::terminated ||
                        info.state == GuestThreadState32::failed;
                }
                case WaitObjectKind::child: {
                    if (processManager == nullptr) {
                        invalidHandle = true;
                        return true;
                    }
                    bool signaled = false;
                    std::uint32_t error = 0U;
                    if (!processManager->waitForChild(
                            threadHandle, 0U, signaled, error)) {
                        invalidHandle = true;
                        return true;
                    }
                    return signaled;
                }
                }
                return false;
            };

            bool conditionSatisfied = false;
            bool ioCompletion = false;
            if (!scheduler.runUntilConditionAlertableFor(
                    objectReady, timeout, kWaitInstructionBudget, state,
                    const_cast<Stack32&>(stack),
                    conditionSatisfied, ioCompletion)) {
                environment.setLastError(kErrorNotSupported);
                setEax(state, kWaitFailed);
                return true;
            }
            if (ioCompletion) {
                setEax(state, kWaitIoCompletion);
                return true;
            }
            if (invalidHandle) {
                environment.setLastError(kGuestErrorInvalidHandle);
                setEax(state, kWaitFailed);
                return true;
            }
            if (!conditionSatisfied) {
                setEax(state, kWaitTimeout);
                return true;
            }

            std::uint32_t error = 0U;
            if (kind == WaitObjectKind::event) {
                bool signaled = false;
                if (!syncObjects->waitEvent(threadHandle, signaled, error) ||
                    !signaled) {
                    environment.setLastError(
                        error == 0U ? kGuestErrorInvalidHandle : error);
                    setEax(state, kWaitFailed);
                    return true;
                }
                setEax(state, kWaitObject0);
                return true;
            }
            if (kind == WaitObjectKind::mutex) {
                bool acquired = false;
                bool abandoned = false;
                if (!syncObjects->acquireMutex(
                        threadHandle, waitingThreadId,
                        acquired, abandoned, error)) {
                    environment.setLastError(error);
                    setEax(state, kWaitFailed);
                    return true;
                }
                setEax(state, acquired
                    ? (abandoned ? kWaitAbandoned0 : kWaitObject0)
                    : kWaitTimeout);
                return true;
            }
            if (kind == WaitObjectKind::semaphore) {
                bool acquired = false;
                if (!syncObjects->acquireSemaphore(
                        threadHandle, acquired, error)) {
                    environment.setLastError(error);
                    setEax(state, kWaitFailed);
                    return true;
                }
                setEax(state, acquired ? kWaitObject0 : kWaitTimeout);
                return true;
            }

            GuestThreadInfo32 info{};
            if (!scheduler.getThreadInfo(threadHandle, info, error)) {
                environment.setLastError(error);
                setEax(state, kWaitFailed);
                return true;
            }
            setEax(state,
                info.state == GuestThreadState32::terminated ||
                info.state == GuestThreadState32::failed
                    ? kWaitObject0
                    : kWaitTimeout);
            return true;
        }

        bool signaled = false;
        std::uint32_t error = 0U;
        if (syncObjects != nullptr &&
            syncObjects->isEventHandle(threadHandle)) {
            if (!syncObjects->waitEvent(threadHandle, signaled, error)) {
                environment.setLastError(error);
                setEax(state, kWaitFailed);
                return true;
            }
            if (!signaled && timeout != 0U) {
                bool conditionSatisfied = false;
                if (!runWaitForCondition(
                        scheduler, timeout,
                        [syncObjects, threadHandle]() {
                            return !syncObjects->isEventHandle(threadHandle) ||
                                syncObjects->isSignaled(threadHandle);
                        },
                        conditionSatisfied)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, kWaitFailed);
                    return true;
                }
                if (!syncObjects->waitEvent(threadHandle, signaled, error)) {
                    environment.setLastError(error);
                    setEax(state, kWaitFailed);
                    return true;
                }
            }
        } else if (syncObjects != nullptr &&
                   syncObjects->isMutexHandle(threadHandle)) {
            const auto waitingThreadId = environment.threadId();
            bool acquired = false;
            bool abandoned = false;
            if (!syncObjects->acquireMutex(
                    threadHandle, waitingThreadId,
                    acquired, abandoned, error)) {
                environment.setLastError(error);
                setEax(state, kWaitFailed);
                return true;
            }
            if (!acquired && timeout != 0U) {
                bool conditionSatisfied = false;
                if (!runWaitForCondition(
                        scheduler, timeout,
                        [syncObjects, threadHandle, waitingThreadId]() {
                            return !syncObjects->isMutexHandle(threadHandle) ||
                                syncObjects->isMutexAvailable(
                                    threadHandle, waitingThreadId);
                        },
                        conditionSatisfied)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, kWaitFailed);
                    return true;
                }
                if (conditionSatisfied &&
                    !syncObjects->acquireMutex(
                        threadHandle, waitingThreadId,
                        acquired, abandoned, error)) {
                    environment.setLastError(error);
                    setEax(state, kWaitFailed);
                    return true;
                }
            }
            setEax(state, acquired
                ? (abandoned ? kWaitAbandoned0 : kWaitObject0)
                : kWaitTimeout);
            return true;
        } else if (syncObjects != nullptr &&
                   syncObjects->isSemaphoreHandle(threadHandle)) {
            bool acquired = false;
            if (!syncObjects->acquireSemaphore(
                    threadHandle, acquired, error)) {
                environment.setLastError(error);
                setEax(state, kWaitFailed);
                return true;
            }
            if (!acquired && timeout != 0U) {
                bool conditionSatisfied = false;
                if (!runWaitForCondition(
                        scheduler, timeout,
                        [syncObjects, threadHandle]() {
                            return !syncObjects->isSemaphoreHandle(threadHandle) ||
                                syncObjects->isSemaphoreAvailable(threadHandle);
                        },
                        conditionSatisfied)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, kWaitFailed);
                    return true;
                }
                if (conditionSatisfied &&
                    !syncObjects->acquireSemaphore(
                        threadHandle, acquired, error)) {
                    environment.setLastError(error);
                    setEax(state, kWaitFailed);
                    return true;
                }
            }
            setEax(state, acquired ? kWaitObject0 : kWaitTimeout);
            return true;
        } else if (!scheduler.waitForThread(
                       threadHandle, timeout, kWaitInstructionBudget,
                       signaled, error)) {
            environment.setLastError(error);
            setEax(state, kWaitFailed);
            return true;
        }
        setEax(state, signaled ? kWaitObject0 : kWaitTimeout);
        return true;
    };

    const auto waitForSingleObject = [waitForSingleObjectImpl](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        return waitForSingleObjectImpl(state, guestMemory, stack, false);
    };
    const auto waitForSingleObjectEx = [waitForSingleObjectImpl](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        return waitForSingleObjectImpl(state, guestMemory, stack, true);
    };

    const auto waitForMultipleObjectsImpl = [
        &scheduler, &environment, syncObjects, processManager](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack,
        bool extended) {
        std::uint32_t count = 0U;
        std::uint32_t handlesAddress = 0U;
        std::uint32_t waitAllValue = 0U;
        std::uint32_t timeout = 0U;
        std::uint32_t alertableValue = 0U;
        if (!readArgument(guestMemory, stack, 0U, count) ||
            !readArgument(guestMemory, stack, 1U, handlesAddress) ||
            !readArgument(guestMemory, stack, 2U, waitAllValue) ||
            !readArgument(guestMemory, stack, 3U, timeout) ||
            (extended && !readArgument(
                guestMemory, stack, 4U, alertableValue)) ||
            count == 0U || count > kWaitMaximumObjects ||
            handlesAddress == 0U ||
            !guestMemory.canRead(
                handlesAddress, count * sizeof(std::uint32_t))) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, kWaitFailed);
            return true;
        }

        std::array<WaitObject, kWaitMaximumObjects> objects{};
        std::array<bool, kWaitMaximumObjects> ready{};
        for (std::uint32_t index = 0U; index < count; ++index) {
            const auto address = static_cast<std::uint64_t>(handlesAddress) +
                static_cast<std::uint64_t>(index) * sizeof(std::uint32_t);
            std::uint32_t handle = 0U;
            if (address > std::numeric_limits<std::uint32_t>::max() ||
                !guestMemory.read32(static_cast<std::uint32_t>(address), handle)) {
                environment.setLastError(kThreadErrorNoAccess);
                setEax(state, kWaitFailed);
                return true;
            }
            for (std::uint32_t previous = 0U; previous < index; ++previous) {
                if (objects[previous].handle == handle) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, kWaitFailed);
                    return true;
                }
            }

            objects[index].handle = handle;
            if (syncObjects != nullptr &&
                syncObjects->isEventHandle(handle)) {
                objects[index].kind = WaitObjectKind::event;
            } else if (syncObjects != nullptr &&
                       syncObjects->isMutexHandle(handle)) {
                objects[index].kind = WaitObjectKind::mutex;
            } else if (syncObjects != nullptr &&
                       syncObjects->isSemaphoreHandle(handle)) {
                objects[index].kind = WaitObjectKind::semaphore;
            } else if (processManager != nullptr) {
                bool childThreadHandle = false;
                if (processManager->isChildHandle(
                        handle, childThreadHandle)) {
                    objects[index].kind = WaitObjectKind::child;
                } else {
                    GuestThreadInfo32 info{};
                    std::uint32_t error = 0U;
                    if (!scheduler.getThreadInfo(handle, info, error)) {
                        environment.setLastError(error);
                        setEax(state, kWaitFailed);
                        return true;
                    }
                    objects[index].kind = WaitObjectKind::thread;
                }
            } else {
                GuestThreadInfo32 info{};
                std::uint32_t error = 0U;
                if (!scheduler.getThreadInfo(handle, info, error)) {
                    environment.setLastError(error);
                    setEax(state, kWaitFailed);
                    return true;
                }
                objects[index].kind = WaitObjectKind::thread;
            }
        }

        const auto waitingThreadId = environment.threadId();
        bool invalidHandle = false;
        std::uint32_t waitError = 0U;
        const auto evaluateReady = [&]() {
            bool allReady = true;
            bool anyReady = false;
            invalidHandle = false;
            waitError = 0U;
            for (std::uint32_t index = 0U; index < count; ++index) {
                bool objectReady = false;
                const auto& object = objects[index];
                switch (object.kind) {
                case WaitObjectKind::event:
                    if (!syncObjects->isEventHandle(object.handle)) {
                        invalidHandle = true;
                        return true;
                    }
                    objectReady = syncObjects->isSignaled(object.handle);
                    break;
                case WaitObjectKind::mutex:
                    if (!syncObjects->isMutexHandle(object.handle)) {
                        invalidHandle = true;
                        return true;
                    }
                    objectReady = syncObjects->isMutexAvailable(
                        object.handle, waitingThreadId);
                    break;
                case WaitObjectKind::semaphore:
                    if (!syncObjects->isSemaphoreHandle(object.handle)) {
                        invalidHandle = true;
                        return true;
                    }
                    objectReady = syncObjects->isSemaphoreAvailable(object.handle);
                    break;
                case WaitObjectKind::thread: {
                    GuestThreadInfo32 info{};
                    std::uint32_t error = 0U;
                    if (!scheduler.getThreadInfo(object.handle, info, error)) {
                        invalidHandle = true;
                        return true;
                    }
                    objectReady =
                        info.state == GuestThreadState32::terminated ||
                        info.state == GuestThreadState32::failed;
                    break;
                }
                case WaitObjectKind::child: {
                    if (processManager == nullptr) {
                        invalidHandle = true;
                        waitError = kGuestErrorInvalidHandle;
                        return true;
                    }
                    bool childReady = false;
                    std::uint32_t error = 0U;
                    if (!processManager->waitForChild(
                            object.handle, 0U, childReady, error)) {
                        invalidHandle = true;
                        waitError = error;
                        return true;
                    }
                    objectReady = childReady;
                    break;
                }
                }
                ready[index] = objectReady;
                allReady = allReady && objectReady;
                anyReady = anyReady || objectReady;
            }
            return waitAllValue != 0U ? allReady : anyReady;
        };

        bool conditionSatisfied = false;
        if (extended && alertableValue != 0U) {
            bool ioCompletion = false;
            if (!scheduler.runUntilConditionAlertableFor(
                    evaluateReady, timeout, kWaitInstructionBudget, state,
                    const_cast<Stack32&>(stack),
                    conditionSatisfied, ioCompletion)) {
                environment.setLastError(kErrorNotSupported);
                setEax(state, kWaitFailed);
                return true;
            }
            if (ioCompletion) {
                setEax(state, kWaitIoCompletion);
                return true;
            }
            if (!invalidHandle) conditionSatisfied = evaluateReady();
        } else {
            conditionSatisfied = evaluateReady();
            if (!conditionSatisfied && timeout != 0U) {
                if (!runWaitForCondition(
                        scheduler, timeout, evaluateReady,
                        conditionSatisfied)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, kWaitFailed);
                    return true;
                }
                conditionSatisfied = evaluateReady();
            }
        }
        if (invalidHandle) {
            environment.setLastError(
                waitError == 0U ? kGuestErrorInvalidHandle : waitError);
            setEax(state, kWaitFailed);
            return true;
        }
        if (!conditionSatisfied) {
            setEax(state, kWaitTimeout);
            return true;
        }

        bool abandoned = false;
        if (waitAllValue != 0U) {
            for (std::uint32_t index = 0U; index < count; ++index) {
                const auto& object = objects[index];
                if (object.kind == WaitObjectKind::event) {
                    bool consumed = false;
                    std::uint32_t error = 0U;
                    if (!syncObjects->waitEvent(
                            object.handle, consumed, error) || !consumed) {
                        environment.setLastError(
                            error == 0U ? kGuestErrorInvalidHandle : error);
                        setEax(state, kWaitFailed);
                        return true;
                    }
                } else if (object.kind == WaitObjectKind::mutex) {
                    bool acquired = false;
                    bool objectAbandoned = false;
                    std::uint32_t error = 0U;
                    if (!syncObjects->acquireMutex(
                            object.handle, waitingThreadId,
                            acquired, objectAbandoned, error) || !acquired) {
                        environment.setLastError(
                            error == 0U ? kGuestErrorInvalidHandle : error);
                        setEax(state, kWaitFailed);
                        return true;
                    }
                    abandoned = abandoned || objectAbandoned;
                } else if (object.kind == WaitObjectKind::semaphore) {
                    bool acquired = false;
                    std::uint32_t error = 0U;
                    if (!syncObjects->acquireSemaphore(
                            object.handle, acquired, error) || !acquired) {
                        environment.setLastError(
                            error == 0U ? kGuestErrorInvalidHandle : error);
                        setEax(state, kWaitFailed);
                        return true;
                    }
                } else if (object.kind == WaitObjectKind::thread) {
                    GuestThreadInfo32 info{};
                    std::uint32_t error = 0U;
                    if (!scheduler.getThreadInfo(object.handle, info, error) ||
                        (info.state != GuestThreadState32::terminated &&
                         info.state != GuestThreadState32::failed)) {
                        environment.setLastError(
                            error == 0U ? kGuestErrorInvalidHandle : error);
                        setEax(state, kWaitFailed);
                        return true;
                    }
                }
            }
            setEax(state, abandoned ? kWaitAbandoned0 : kWaitObject0);
            return true;
        }

        std::uint32_t selected = count;
        for (std::uint32_t index = 0U; index < count; ++index) {
            if (ready[index]) {
                selected = index;
                break;
            }
        }
        if (selected == count) {
            setEax(state, kWaitTimeout);
            return true;
        }

        const auto& object = objects[selected];
        if (object.kind == WaitObjectKind::event) {
            bool consumed = false;
            std::uint32_t error = 0U;
            if (!syncObjects->waitEvent(object.handle, consumed, error) ||
                !consumed) {
                environment.setLastError(
                    error == 0U ? kGuestErrorInvalidHandle : error);
                setEax(state, kWaitFailed);
                return true;
            }
        } else if (object.kind == WaitObjectKind::mutex) {
            bool acquired = false;
            bool objectAbandoned = false;
            std::uint32_t error = 0U;
            if (!syncObjects->acquireMutex(
                    object.handle, waitingThreadId,
                    acquired, objectAbandoned, error) || !acquired) {
                environment.setLastError(
                    error == 0U ? kGuestErrorInvalidHandle : error);
                setEax(state, kWaitFailed);
                return true;
            }
            abandoned = objectAbandoned;
        } else if (object.kind == WaitObjectKind::semaphore) {
            bool acquired = false;
            std::uint32_t error = 0U;
            if (!syncObjects->acquireSemaphore(
                    object.handle, acquired, error) || !acquired) {
                environment.setLastError(
                    error == 0U ? kGuestErrorInvalidHandle : error);
                setEax(state, kWaitFailed);
                return true;
            }
        } else if (object.kind == WaitObjectKind::thread) {
            GuestThreadInfo32 info{};
            std::uint32_t error = 0U;
            if (!scheduler.getThreadInfo(object.handle, info, error) ||
                (info.state != GuestThreadState32::terminated &&
                 info.state != GuestThreadState32::failed)) {
                environment.setLastError(
                    error == 0U ? kGuestErrorInvalidHandle : error);
                setEax(state, kWaitFailed);
                return true;
            }
        }
        setEax(state, (abandoned ? kWaitAbandoned0 : kWaitObject0) + selected);
        return true;
    };

    const auto waitForMultipleObjects = [waitForMultipleObjectsImpl](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        return waitForMultipleObjectsImpl(
            state, guestMemory, stack, false);
    };
    const auto waitForMultipleObjectsEx = [waitForMultipleObjectsImpl](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        return waitForMultipleObjectsImpl(
            state, guestMemory, stack, true);
    };

    const auto switchToThread = [&scheduler, &environment](
        CpuState32& state, Memory32&, const Stack32&) {
        bool anotherThreadRan = false;
        if (!scheduler.yieldCurrentThread(
                kWaitInstructionBudget, anotherThreadRan)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        setEax(state, anotherThreadRan ? 1U : 0U);
        return true;
    };

    const auto sleep = [&scheduler, &environment](
        CpuState32&, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t milliseconds = 0U;
        if (!readArgument(guestMemory, stack, 0U, milliseconds)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            return true;
        }
        if (!scheduler.sleepCurrentThread(
                milliseconds, kWaitInstructionBudget)) {
            environment.setLastError(kErrorNotSupported);
        }
        return true;
    };

    const auto queueUserApc = [&scheduler, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t callbackAddress = 0U;
        std::uint32_t threadHandle = 0U;
        std::uint32_t data = 0U;
        if (!readArgument(guestMemory, stack, 0U, callbackAddress) ||
            !readArgument(guestMemory, stack, 1U, threadHandle) ||
            !readArgument(guestMemory, stack, 2U, data)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }

        std::uint32_t error = 0U;
        if (!scheduler.queueUserApc(
                threadHandle, callbackAddress, data, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto sleepEx = [&scheduler, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t milliseconds = 0U;
        std::uint32_t alertable = 0U;
        if (!readArgument(guestMemory, stack, 0U, milliseconds) ||
            !readArgument(guestMemory, stack, 1U, alertable)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, kWaitFailed);
            return true;
        }

        bool ioCompletion = false;
        if (!scheduler.sleepCurrentThreadEx(
                state, const_cast<Stack32&>(stack), milliseconds,
                alertable != 0U, kWaitInstructionBudget, ioCompletion)) {
            environment.setLastError(kErrorNotSupported);
            setEax(state, kWaitFailed);
            return true;
        }
        setEax(state, ioCompletion ? kWaitIoCompletion : kWaitObject0);
        return true;
    };

    const auto tlsAlloc = [&scheduler, &environment](
        CpuState32& state, Memory32&, const Stack32&) {
        std::uint32_t index = kGuestTlsOutOfIndexes;
        if (!scheduler.allocateTlsIndex(index)) {
            environment.setLastError(kThreadErrorNoMoreItems);
            setEax(state, kGuestTlsOutOfIndexes);
            return true;
        }
        setEax(state, index);
        return true;
    };

    const auto tlsFree = [&scheduler, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t index = 0U;
        if (!readArgument(guestMemory, stack, 0U, index) ||
            !scheduler.freeTlsIndex(index)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto tlsGetValue = [&scheduler, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t index = 0U;
        std::uint32_t value = 0U;
        if (!readArgument(guestMemory, stack, 0U, index) ||
            !scheduler.getTlsValue(index, value)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        // TlsGetValue clears LastError on success so a null value can be
        // distinguished from an invalid TLS index.
        environment.setLastError(0U);
        setEax(state, value);
        return true;
    };

    const auto tlsSetValue = [&scheduler, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t index = 0U;
        std::uint32_t value = 0U;
        if (!readArgument(guestMemory, stack, 0U, index) ||
            !readArgument(guestMemory, stack, 1U, value) ||
            !scheduler.setTlsValue(index, value)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const std::array<Definition, kThreadWin32ApiCount> definitions{{
        {"CreateThread", 24U, createThread},
        {"ExitThread", 4U, exitThread, true},
        {"GetExitCodeThread", 8U, getExitCodeThread},
        {"GetThreadId", 4U, getThreadId},
        {"WaitForSingleObject", 8U, waitForSingleObject},
        {"WaitForSingleObjectEx", 12U, waitForSingleObjectEx},
        {"WaitForMultipleObjects", 16U, waitForMultipleObjects},
        {"WaitForMultipleObjectsEx", 20U, waitForMultipleObjectsEx},
        {"SwitchToThread", 0U, switchToThread},
        {"Sleep", 4U, sleep},
        {"QueueUserAPC", 12U, queueUserApc},
        {"SleepEx", 8U, sleepEx},
        {"TlsAlloc", 0U, tlsAlloc},
        {"TlsFree", 4U, tlsFree},
        {"TlsGetValue", 4U, tlsGetValue},
        {"TlsSetValue", 8U, tlsSetValue}
    }};

    for (std::size_t index = 0U; index < definitions.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        const auto& definition = definitions[index];
        if (!dispatcher.registerHandler(
                address, definition.cleanup, definition.handler,
                definition.terminatesThread) ||
            !registry.registerFunction(
                "kernel32.dll", definition.name, address) ||
            !registry.registerFunction(
                "kernelbase.dll", definition.name, address)) {
            result.error = "Could not register a thread Win32 API handler";
            return result;
        }
    }

    scheduler.setCurrentThreadChangedCallback(
        [&environment](std::uint32_t threadId) {
            environment.setThreadId(threadId);
        });

    if (syncObjects != nullptr) {
        scheduler.setThreadTerminatedCallback(
            [syncObjects](std::uint32_t threadId) {
                syncObjects->abandonMutexesOwnedBy(threadId);
            });
    }

    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
