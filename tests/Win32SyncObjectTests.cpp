#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/Win32SyncObjects.hpp"
#include "wincompat/runtime/Win32ThreadApi.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {

using wincompat::cpu::CpuState32;
using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::cpu::Register32;
using wincompat::cpu::Stack32;
using wincompat::pe::ImportedSymbol;
using wincompat::runtime::ApiLookupStatus;
using wincompat::runtime::ApiRegistry;
using wincompat::runtime::GuestApiDispatcher;
using wincompat::runtime::GuestCodeRegion32;
using wincompat::runtime::GuestSyncObjectManager;
using wincompat::runtime::GuestThreadScheduler32;
using wincompat::runtime::VirtualFileSystem;
using wincompat::runtime::Win32ApiEnvironment;

constexpr std::uint32_t kIatAddress = 0x3000U;
constexpr std::uint32_t kChildIatAddress = 0x3004U;
constexpr std::uint32_t kCallerCode = 0x4000U;
constexpr std::uint32_t kOutputAddress = 0x5000U;
constexpr std::uint32_t kCriticalSectionAddress = 0x5200U;
constexpr std::uint32_t kChildCode = 0x6000U;
constexpr std::uint32_t kMutexOwnerCode = 0x6020U;
constexpr std::uint32_t kCriticalWaitCode = 0x6040U;
constexpr std::uint32_t kCoreThunkBase = 0x7000U;
constexpr std::uint32_t kFileThunkBase = 0x7200U;
constexpr std::uint32_t kThreadThunkBase = 0x7400U;
constexpr std::uint32_t kEventThunkBase = 0x7600U;
constexpr std::uint32_t kStackBase = 0x8000U;
constexpr std::uint32_t kStackSize = 4096U;
constexpr std::uint32_t kStackTop = kStackBase + kStackSize;
constexpr std::uint32_t kExpectedChildEventHandle = 0xF0000002U;
constexpr std::uint32_t kExpectedOwnedMutexHandle = 0xF0000003U;
constexpr std::uint32_t kExpectedAbandonedMutexHandle = 0xF0000004U;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

std::uint32_t reg(const CpuState32& state, Register32 value) {
    return state.registers[static_cast<std::size_t>(value)];
}

std::uint32_t resolveAddress(const ApiRegistry& registry,
                             const char* name) {
    ImportedSymbol symbol{};
    symbol.name = name;
    const auto resolution = registry.resolve("kernel32.dll", symbol);
    return resolution.status == ApiLookupStatus::found
        ? resolution.guestAddress
        : 0U;
}

bool mapCode(Memory32& memory,
             std::uint32_t address,
             const std::vector<std::uint8_t>& bytes) {
    if (!memory.map(address, static_cast<std::uint32_t>(bytes.size()),
                    MemoryPermissions{true, true, false}) ||
        !memory.writeBytes(address, bytes)) {
        return false;
    }
    return memory.protect(
        address, static_cast<std::uint32_t>(bytes.size()),
        MemoryPermissions{true, false, true});
}

wincompat::cpu::ExecutionResult invoke(
    Memory32& memory,
    Stack32& stack,
    const GuestApiDispatcher& dispatcher,
    std::uint32_t thunkAddress,
    const std::vector<std::uint32_t>& arguments = {}) {
    wincompat::cpu::ExecutionResult failed{};
    if (thunkAddress == 0U ||
        !memory.write32(kIatAddress, thunkAddress) ||
        !stack.setStackPointer(kStackTop)) {
        failed.reason = wincompat::cpu::StopReason::invalidState;
        failed.error = "Could not prepare API invocation";
        return failed;
    }
    for (auto argument = arguments.rbegin();
         argument != arguments.rend(); ++argument) {
        if (!stack.push32(*argument)) {
            failed.reason = wincompat::cpu::StopReason::stackFault;
            failed.error = "Could not push API arguments";
            return failed;
        }
    }
    return wincompat::runtime::run32WithApiDispatch(
        memory, stack, kCallerCode, 7U, CpuState32{}, dispatcher);
}

} // namespace

int main() {
    bool ok = true;
    Memory32 memory(4U * 1024U * 1024U);
    Stack32 callerStack(memory, kStackBase, kStackSize);
    ApiRegistry registry;
    GuestApiDispatcher dispatcher;
    Win32ApiEnvironment environment(4242U, 77U);
    VirtualFileSystem fileSystem;
    GuestSyncObjectManager syncObjects;

    const std::vector<std::uint8_t> callerCode{
        0xFFU, 0x15U, 0x00U, 0x30U, 0x00U, 0x00U, // call [0x3000]
        0x90U
    };
    // The third event handle is deliberately embedded as a known bounded
    // guest value. The child calls SetEvent and returns through RET 4.
    const std::vector<std::uint8_t> childCode{
        0x68U, 0x02U, 0x00U, 0x00U, 0xF0U,        // push 0xF0000002
        0xFFU, 0x15U, 0x04U, 0x30U, 0x00U, 0x00U, // call [0x3004]
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    const std::vector<std::uint8_t> mutexOwnerCode{
        0x68U, 0xFFU, 0xFFU, 0xFFU, 0xFFU,        // push INFINITE
        0x68U, 0x04U, 0x00U, 0x00U, 0xF0U,        // push mutex handle
        0xFFU, 0x15U, 0x08U, 0x30U, 0x00U, 0x00U, // call [0x3008]
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    const std::vector<std::uint8_t> criticalWaitCode{
        0x68U, 0x00U, 0x52U, 0x00U, 0x00U,        // push critical section pointer
        0xFFU, 0x15U, 0x0CU, 0x30U, 0x00U, 0x00U, // call EnterCriticalSection
        0x90U,                                    // pause while holding the lock
        0x68U, 0x00U, 0x52U, 0x00U, 0x00U,        // push critical section pointer
        0xFFU, 0x15U, 0x10U, 0x30U, 0x00U, 0x00U, // call LeaveCriticalSection
        0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U,        // mov eax,42
        0xC2U, 0x04U, 0x00U                       // ret 4
    };

    ok &= expect(memory.map(kIatAddress, 20U,
                            MemoryPermissions{true, true, false}),
                 "maps main and child IAT slots");
    ok &= expect(memory.map(kOutputAddress, 16U,
                            MemoryPermissions{true, true, false}),
                 "maps writable output storage");
    ok &= expect(memory.map(kCriticalSectionAddress, 24U,
                            MemoryPermissions{true, true, false}),
                 "maps a guest CRITICAL_SECTION structure");
    ok &= expect(mapCode(memory, kCallerCode, callerCode),
                 "maps the API caller code");
    ok &= expect(mapCode(memory, kChildCode, childCode),
                 "maps the event-signaling child routine");
    ok &= expect(mapCode(memory, kMutexOwnerCode, mutexOwnerCode),
                 "maps the mutex-owning child routine");
    ok &= expect(mapCode(memory, kCriticalWaitCode, criticalWaitCode),
                 "maps the critical-section child routine");

    const std::array<GuestCodeRegion32, 3U> childRegions{{
        {kChildCode, static_cast<std::uint32_t>(childCode.size())},
        {kMutexOwnerCode, static_cast<std::uint32_t>(mutexOwnerCode.size())},
        {kCriticalWaitCode, static_cast<std::uint32_t>(criticalWaitCode.size())}
    }};
    GuestThreadScheduler32 scheduler(
        memory, dispatcher, childRegions,
        77U, 64U * 1024U, 0x70000000U);
    ok &= expect(scheduler.valid(), "creates the guest thread scheduler");

    const auto core = wincompat::runtime::registerCoreWin32Apis(
        registry, dispatcher, memory, environment, kCoreThunkBase);
    ok &= expect(core.success, "installs core Win32 APIs");
    const auto files = wincompat::runtime::registerFileWin32Apis(
        registry, dispatcher, memory, environment, fileSystem,
        kFileThunkBase, &scheduler, &syncObjects);
    ok &= expect(files.success, "installs shared CloseHandle routing");
    const auto threads = wincompat::runtime::registerThreadWin32Apis(
        registry, dispatcher, memory, environment, scheduler,
        kThreadThunkBase, &syncObjects);
    ok &= expect(threads.success, "connects WaitForSingleObject to events");
    const auto events = wincompat::runtime::registerSyncObjectWin32Apis(
        registry, dispatcher, memory, environment, syncObjects,
        kEventThunkBase, &scheduler);
    ok &= expect(events.success && events.apiCount == 22U,
                 "registers event, mutex, semaphore and critical section APIs");

    const auto createEvent = resolveAddress(registry, "CreateEventA");
    const auto createEventW = resolveAddress(registry, "CreateEventW");
    const auto openEventA = resolveAddress(registry, "OpenEventA");
    const auto openEventW = resolveAddress(registry, "OpenEventW");
    const auto setEvent = resolveAddress(registry, "SetEvent");
    const auto resetEvent = resolveAddress(registry, "ResetEvent");
    const auto waitForObject = resolveAddress(registry, "WaitForSingleObject");
    const auto createThread = resolveAddress(registry, "CreateThread");
    const auto closeHandle = resolveAddress(registry, "CloseHandle");
    const auto createMutex = resolveAddress(registry, "CreateMutexA");
    const auto createMutexW = resolveAddress(registry, "CreateMutexW");
    const auto openMutexA = resolveAddress(registry, "OpenMutexA");
    const auto openMutexW = resolveAddress(registry, "OpenMutexW");
    const auto releaseMutex = resolveAddress(registry, "ReleaseMutex");
    const auto createSemaphore = resolveAddress(registry, "CreateSemaphoreA");
    const auto createSemaphoreW = resolveAddress(registry, "CreateSemaphoreW");
    const auto openSemaphoreA = resolveAddress(registry, "OpenSemaphoreA");
    const auto openSemaphoreW = resolveAddress(registry, "OpenSemaphoreW");
    const auto releaseSemaphore = resolveAddress(registry, "ReleaseSemaphore");
    const auto initializeCriticalSection =
        resolveAddress(registry, "InitializeCriticalSection");
    const auto initializeCriticalSectionAndSpinCount =
        resolveAddress(registry, "InitializeCriticalSectionAndSpinCount");
    const auto enterCriticalSection =
        resolveAddress(registry, "EnterCriticalSection");
    const auto tryEnterCriticalSection =
        resolveAddress(registry, "TryEnterCriticalSection");
    const auto leaveCriticalSection =
        resolveAddress(registry, "LeaveCriticalSection");
    const auto deleteCriticalSection =
        resolveAddress(registry, "DeleteCriticalSection");
    ok &= expect(createEvent != 0U && createEventW != 0U &&
                     openEventA != 0U && openEventW != 0U &&
                     setEvent != 0U && resetEvent != 0U &&
                     waitForObject != 0U && createThread != 0U &&
                     closeHandle != 0U && createMutex != 0U &&
                     createMutexW != 0U && openMutexA != 0U &&
                     openMutexW != 0U && releaseMutex != 0U &&
                     createSemaphore != 0U && createSemaphoreW != 0U &&
                     openSemaphoreA != 0U && openSemaphoreW != 0U &&
                     releaseSemaphore != 0U &&
                     initializeCriticalSection != 0U &&
                     initializeCriticalSectionAndSpinCount != 0U &&
                     enterCriticalSection != 0U &&
                     tryEnterCriticalSection != 0U &&
                     leaveCriticalSection != 0U &&
                     deleteCriticalSection != 0U,
                 "resolves event, mutex, semaphore and critical section APIs");

    auto result = invoke(
        memory, callerStack, dispatcher, createEvent, {0U, 1U, 0U, 0U});
    const auto manualEvent = reg(result.state, Register32::eax);
    ok &= expect(result.completed() &&
                     manualEvent == 0xF0000000U &&
                     syncObjects.eventCount() == 1U,
                 "creates an initially nonsignaled manual-reset event");

    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {manualEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "zero-timeout wait polls an unsignaled event");

    const auto finiteEventWaitStart = std::chrono::steady_clock::now();
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {manualEvent, 5U});
    const auto finiteEventWaitDuration =
        std::chrono::steady_clock::now() - finiteEventWaitStart;
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout &&
                     finiteEventWaitDuration >= std::chrono::milliseconds(5),
                 "finite event wait observes its monotonic timeout");

    result = invoke(memory, callerStack, dispatcher, setEvent, {manualEvent});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "SetEvent signals the manual-reset event");
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {manualEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "manual-reset event satisfies a wait");
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {manualEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "manual-reset event remains signaled after a wait");

    result = invoke(memory, callerStack, dispatcher, resetEvent, {manualEvent});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "ResetEvent clears the manual-reset event");
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {manualEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "reset event no longer satisfies a wait");

    result = invoke(
        memory, callerStack, dispatcher, createEvent, {0U, 0U, 1U, 0U});
    const auto autoEvent = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && autoEvent == 0xF0000001U,
                 "creates an initially signaled auto-reset event");
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {autoEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "auto-reset event satisfies its first wait");
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {autoEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "auto-reset event clears its signal after one waiter");

    result = invoke(
        memory, callerStack, dispatcher, createEvent, {0U, 1U, 0U, 0U});
    const auto childEvent = reg(result.state, Register32::eax);
    ok &= expect(result.completed() &&
                     childEvent == kExpectedChildEventHandle,
                 "creates the event used by the child-thread signal test");

    ok &= expect(memory.write32(kChildIatAddress, setEvent),
                 "binds the child SetEvent import");
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kChildCode, 0U, 0U, 0U});
    const auto childThread = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && childThread != 0U,
                 "creates a child thread that will signal an event");

    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {childEvent, wincompat::runtime::kGuestInfiniteWait});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "infinite event wait schedules the child that signals it");

    result = invoke(
        memory, callerStack, dispatcher, resetEvent, {childEvent});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "resets the child event before the finite-wait test");
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kChildCode, 0U, 0U, 0U});
    const auto finiteWaitChild = reg(result.state, Register32::eax);
    ok &= expect(finiteWaitChild != 0U,
                 "creates a child for the finite event-wait test");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {childEvent, 1000U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "finite event wait schedules a child that signals the event");

    result = invoke(memory, callerStack, dispatcher, closeHandle, {childEvent});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "CloseHandle closes event object handles");
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {childEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitFailed &&
                     environment.lastError() ==
                         wincompat::runtime::kGuestErrorInvalidHandle,
                 "closed event handles are rejected by wait APIs");

    result = invoke(memory, callerStack, dispatcher, setEvent, {0x12345678U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorInvalidHandle,
                 "SetEvent rejects unknown event handles");

    result = invoke(
        memory, callerStack, dispatcher, createMutex, {0U, 1U, 0U});
    const auto ownedMutex = reg(result.state, Register32::eax);
    ok &= expect(result.completed() &&
                     ownedMutex == kExpectedOwnedMutexHandle,
                 "CreateMutexA can grant initial ownership to the creator");
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {ownedMutex, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "an owner can recursively acquire its mutex");
    result = invoke(memory, callerStack, dispatcher, releaseMutex, {ownedMutex});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "ReleaseMutex decrements recursive ownership");
    result = invoke(memory, callerStack, dispatcher, releaseMutex, {ownedMutex});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "ReleaseMutex releases the final recursive ownership");
    result = invoke(memory, callerStack, dispatcher, releaseMutex, {ownedMutex});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kMutexErrorNotOwner,
                 "a non-owner cannot release a mutex");

    result = invoke(
        memory, callerStack, dispatcher, createMutex, {0U, 0U, 0U});
    const auto abandonedMutex = reg(result.state, Register32::eax);
    ok &= expect(result.completed() &&
                     abandonedMutex == kExpectedAbandonedMutexHandle,
                 "creates an unowned mutex for the abandoned-owner test");

    ok &= expect(memory.write32(kChildIatAddress, setEvent) &&
                     memory.write32(0x3008U, waitForObject),
                 "binds child SetEvent and WaitForSingleObject imports");
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kMutexOwnerCode, 0U, 0U, 0U});
    const auto mutexOwnerThread = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && mutexOwnerThread != 0U,
                 "starts a guest thread that takes ownership of a mutex");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {mutexOwnerThread, wincompat::runtime::kGuestInfiniteWait});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "waits for the mutex-owning thread to exit");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {abandonedMutex, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitAbandoned0,
                 "reports WAIT_ABANDONED when a mutex owner exits");
    result = invoke(
        memory, callerStack, dispatcher, releaseMutex, {abandonedMutex});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "the new owner can release an abandoned mutex");

    const auto multipleWait = resolveAddress(registry, "WaitForMultipleObjects");
    ok &= expect(multipleWait != 0U,
                 "resolves WaitForMultipleObjects");

    ok &= expect(memory.write32(kOutputAddress, manualEvent),
                 "prepares an unsignaled event for finite multi-wait");
    const auto finiteMultipleWaitStart = std::chrono::steady_clock::now();
    result = invoke(
        memory, callerStack, dispatcher, multipleWait,
        {1U, kOutputAddress, 0U, 5U});
    const auto finiteMultipleWaitDuration =
        std::chrono::steady_clock::now() - finiteMultipleWaitStart;
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout &&
                     finiteMultipleWaitDuration >= std::chrono::milliseconds(5),
                 "finite WaitForMultipleObjects waits until its deadline");

    result = invoke(
        memory, callerStack, dispatcher, createEvent, {0U, 1U, 1U, 0U});
    const auto multipleWaitEvent = reg(result.state, Register32::eax);
    ok &= expect(result.completed(), "creates a signaled event for multi-wait");
    result = invoke(
        memory, callerStack, dispatcher, createMutex, {0U, 0U, 0U});
    const auto multipleWaitMutex = reg(result.state, Register32::eax);
    ok &= expect(result.completed(), "creates an available mutex for multi-wait");
    ok &= expect(memory.write32(kOutputAddress, multipleWaitEvent) &&
                     memory.write32(kOutputAddress + 4U, multipleWaitMutex),
                 "writes event and mutex handles to the guest wait array");

    result = invoke(
        memory, callerStack, dispatcher, multipleWait,
        {2U, kOutputAddress, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "wait-any returns the lowest-index signaled object");

    result = invoke(
        memory, callerStack, dispatcher, multipleWait,
        {2U, kOutputAddress, 1U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "wait-all acquires both a signaled event and available mutex");
    result = invoke(
        memory, callerStack, dispatcher, releaseMutex, {multipleWaitMutex});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "releases the mutex acquired by wait-all");

    result = invoke(
        memory, callerStack, dispatcher, createSemaphore, {0U, 0U, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorInvalidParameter,
                 "CreateSemaphoreA rejects a zero maximum count");

    result = invoke(
        memory, callerStack, dispatcher, createSemaphore, {0U, 1U, 3U, 0U});
    const auto semaphoreHandle = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && semaphoreHandle != 0U,
                 "creates a counting semaphore with one available permit");
    ok &= expect(memory.write32(kOutputAddress, multipleWaitEvent) &&
                     memory.write32(kOutputAddress + 4U, semaphoreHandle),
                 "writes event and semaphore handles to a wait-all array");
    result = invoke(
        memory, callerStack, dispatcher, multipleWait,
        {2U, kOutputAddress, 1U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "wait-all acquires an available semaphore permit");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {semaphoreHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "wait-all consumes the semaphore count");

    result = invoke(
        memory, callerStack, dispatcher, releaseSemaphore,
        {semaphoreHandle, 2U, kOutputAddress});
    std::uint32_t previousSemaphoreCount = 99U;
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 1U &&
                     memory.read32(kOutputAddress, previousSemaphoreCount) &&
                     previousSemaphoreCount == 0U,
                 "ReleaseSemaphore adds permits and returns the previous count");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {semaphoreHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "the first semaphore permit can be acquired");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {semaphoreHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "the second semaphore permit can be acquired");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {semaphoreHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "semaphore waits time out after the count reaches zero");
    result = invoke(
        memory, callerStack, dispatcher, releaseSemaphore,
        {semaphoreHandle, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorInvalidParameter,
                 "ReleaseSemaphore rejects a zero release count");

    result = invoke(
        memory, callerStack, dispatcher, releaseSemaphore,
        {semaphoreHandle, 4U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kSemaphoreErrorTooManyPosts,
                 "ReleaseSemaphore rejects counts above the configured maximum");

    ok &= expect(memory.write32(kOutputAddress, multipleWaitEvent) &&
                     memory.write32(kOutputAddress + 4U, multipleWaitEvent),
                 "prepares a duplicate-handle wait array");
    result = invoke(
        memory, callerStack, dispatcher, multipleWait,
        {2U, kOutputAddress, 0U, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitFailed &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorInvalidParameter,
                 "rejects duplicate handles in WaitForMultipleObjects");

    result = invoke(
        memory, callerStack, dispatcher,
        initializeCriticalSectionAndSpinCount,
        {kCriticalSectionAddress, 123U});
    std::uint32_t criticalLockCount = 0U;
    std::uint32_t criticalRecursionCount = 0U;
    std::uint32_t criticalOwner = 0U;
    std::uint32_t criticalSpinCount = 0U;
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 1U &&
                     memory.read32(kCriticalSectionAddress + 4U, criticalLockCount) &&
                     criticalLockCount == 0xFFFFFFFFU &&
                     memory.read32(kCriticalSectionAddress + 20U, criticalSpinCount) &&
                     criticalSpinCount == 123U,
                 "initializes the guest CRITICAL_SECTION layout and spin count");

    result = invoke(
        memory, callerStack, dispatcher, enterCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     memory.read32(kCriticalSectionAddress + 8U, criticalRecursionCount) &&
                     criticalRecursionCount == 1U &&
                     memory.read32(kCriticalSectionAddress + 12U, criticalOwner) &&
                     criticalOwner == environment.threadId(),
                 "EnterCriticalSection records ownership and recursion");

    result = invoke(
        memory, callerStack, dispatcher, enterCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     memory.read32(kCriticalSectionAddress + 8U, criticalRecursionCount) &&
                     criticalRecursionCount == 2U,
                 "critical sections support recursive entry");

    result = invoke(
        memory, callerStack, dispatcher, tryEnterCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 1U &&
                     memory.read32(kCriticalSectionAddress + 8U, criticalRecursionCount) &&
                     criticalRecursionCount == 3U,
                 "TryEnterCriticalSection succeeds for the owner");

    environment.setThreadId(88U);
    result = invoke(
        memory, callerStack, dispatcher, tryEnterCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U,
                 "TryEnterCriticalSection fails without blocking for another owner");
    result = invoke(
        memory, callerStack, dispatcher, leaveCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     environment.lastError() ==
                         wincompat::runtime::kMutexErrorNotOwner,
                 "LeaveCriticalSection rejects a non-owner");
    environment.setThreadId(77U);

    result = invoke(
        memory, callerStack, dispatcher, leaveCriticalSection,
        {kCriticalSectionAddress});
    result = invoke(
        memory, callerStack, dispatcher, leaveCriticalSection,
        {kCriticalSectionAddress});
    result = invoke(
        memory, callerStack, dispatcher, leaveCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     memory.read32(kCriticalSectionAddress + 4U, criticalLockCount) &&
                     criticalLockCount == 0xFFFFFFFFU &&
                     memory.read32(kCriticalSectionAddress + 12U, criticalOwner) &&
                     criticalOwner == 0U,
                 "LeaveCriticalSection releases the recursive lock");

    result = invoke(
        memory, callerStack, dispatcher, tryEnterCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 1U,
                 "TryEnterCriticalSection acquires an available critical section");
    result = invoke(
        memory, callerStack, dispatcher, deleteCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     environment.lastError() ==
                         wincompat::runtime::kCriticalSectionErrorBusy &&
                     syncObjects.criticalSectionCount() == 1U,
                 "DeleteCriticalSection rejects a section that is still owned");
    result = invoke(
        memory, callerStack, dispatcher, leaveCriticalSection,
        {kCriticalSectionAddress});
    result = invoke(
        memory, callerStack, dispatcher, deleteCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     syncObjects.criticalSectionCount() == 0U,
                 "DeleteCriticalSection removes an unowned critical section");

    result = invoke(
        memory, callerStack, dispatcher, initializeCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     syncObjects.criticalSectionCount() == 1U,
                 "InitializeCriticalSection initializes with the default spin count");
    result = invoke(
        memory, callerStack, dispatcher, deleteCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     syncObjects.criticalSectionCount() == 0U,
                 "deletes the default-initialized critical section");

    result = invoke(
        memory, callerStack, dispatcher, initializeCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed(), "reinitializes the section for a scheduled waiter");
    ok &= expect(memory.write32(0x300CU, enterCriticalSection) &&
                     memory.write32(0x3010U, leaveCriticalSection),
                 "binds child EnterCriticalSection and LeaveCriticalSection imports");
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kCriticalWaitCode, 0U, 0U, 0U});
    const auto criticalWaitThread = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && criticalWaitThread != 0U,
                 "creates a thread that acquires and releases a critical section");
    const auto firstQuantum = scheduler.runNextQuantum(2U);
    std::uint32_t firstOwner = 0U;
    ok &= expect(firstQuantum.ranThread &&
                     memory.read32(kCriticalSectionAddress + 12U, firstOwner) &&
                     firstOwner == criticalWaitThread,
                 "the child thread owns the critical section after its first quantum");

    result = invoke(
        memory, callerStack, dispatcher, enterCriticalSection,
        {kCriticalSectionAddress});
    std::uint32_t resumedOwner = 0U;
    ok &= expect(result.completed() &&
                     memory.read32(kCriticalSectionAddress + 12U, resumedOwner) &&
                     resumedOwner == 77U,
                 "EnterCriticalSection schedules the owner until it releases the lock");
    result = invoke(
        memory, callerStack, dispatcher, leaveCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed(), "the primary thread releases the acquired section");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {criticalWaitThread, wincompat::runtime::kGuestInfiniteWait});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "the critical-section child thread completes after releasing its lock");
    result = invoke(
        memory, callerStack, dispatcher, closeHandle,
        {criticalWaitThread});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "closes the completed critical-section worker handle");
    result = invoke(
        memory, callerStack, dispatcher, deleteCriticalSection,
        {kCriticalSectionAddress});
    ok &= expect(result.completed() &&
                     syncObjects.criticalSectionCount() == 0U,
                 "deletes the section after both threads have released it");

    result = invoke(memory, callerStack, dispatcher, closeHandle, {semaphoreHandle});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "CloseHandle closes semaphore objects through shared routing");

    result = invoke(memory, callerStack, dispatcher, closeHandle, {ownedMutex});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "CloseHandle closes mutex objects through shared routing");

    // The Unicode creation APIs share the same handle semantics. Null names
    // are supported; named objects and security attributes remain unsupported.
    result = invoke(
        memory, callerStack, dispatcher, createEventW, {0U, 1U, 1U, 0U});
    const auto unicodeEvent = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && unicodeEvent != 0U,
                 "CreateEventW creates an initially signaled manual-reset event");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject, {unicodeEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "WaitForSingleObject waits on a CreateEventW handle");
    result = invoke(memory, callerStack, dispatcher, closeHandle, {unicodeEvent});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "CloseHandle closes a CreateEventW handle");

    result = invoke(
        memory, callerStack, dispatcher, createMutexW, {0U, 0U, 0U});
    const auto unicodeMutex = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && unicodeMutex != 0U,
                 "CreateMutexW creates an unowned mutex");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject, {unicodeMutex, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "WaitForSingleObject acquires a CreateMutexW handle");
    result = invoke(
        memory, callerStack, dispatcher, releaseMutex, {unicodeMutex});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "ReleaseMutex releases a CreateMutexW handle");
    result = invoke(memory, callerStack, dispatcher, closeHandle, {unicodeMutex});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "CloseHandle closes a CreateMutexW handle");

    result = invoke(
        memory, callerStack, dispatcher, createSemaphoreW, {0U, 1U, 2U, 0U});
    const auto unicodeSemaphore = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && unicodeSemaphore != 0U,
                 "CreateSemaphoreW creates a counting semaphore");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject, {unicodeSemaphore, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "WaitForSingleObject consumes a CreateSemaphoreW permit");
    result = invoke(
        memory, callerStack, dispatcher, closeHandle, {unicodeSemaphore});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "CloseHandle closes a CreateSemaphoreW handle");

    // Named synchronization objects expose unique handles over shared state.
    // ANSI and UTF-16 names resolve to the same process-local object.
    const std::array<std::uint8_t, 7U> sharedName{
        'S', 'h', 'a', 'r', 'e', 'd', 0U
    };
    const std::array<std::uint8_t, 14U> sharedNameWide{
        'S', 0U, 'h', 0U, 'a', 0U, 'r', 0U,
        'e', 0U, 'd', 0U, 0U, 0U
    };
    ok &= expect(memory.writeBytes(kOutputAddress, sharedName),
                 "writes an ANSI synchronization object name");
    result = invoke(
        memory, callerStack, dispatcher, createEvent,
        {0U, 1U, 0U, kOutputAddress});
    const auto namedEvent = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && namedEvent != 0U,
                 "CreateEventA creates a named manual-reset event");

    ok &= expect(memory.writeBytes(kOutputAddress, sharedNameWide),
                 "writes the matching UTF-16 synchronization object name");
    result = invoke(
        memory, callerStack, dispatcher, openEventW,
        {0x001F0003U, 0U, kOutputAddress});
    const auto openedEvent = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && openedEvent != 0U &&
                     openedEvent != namedEvent,
                 "OpenEventW returns a distinct handle to the named event");

    result = invoke(
        memory, callerStack, dispatcher, createEventW,
        {0U, 1U, 1U, kOutputAddress});
    const auto duplicateEvent = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && duplicateEvent != 0U &&
                     duplicateEvent != namedEvent &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorAlreadyExists,
                 "CreateEventW opens an existing event and reports already-exists");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {duplicateEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "reopening a named event does not reset its existing state");

    result = invoke(memory, callerStack, dispatcher, setEvent, {namedEvent});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "SetEvent updates the shared named event state");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject, {openedEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "a separately opened event handle observes the shared signal");

    result = invoke(memory, callerStack, dispatcher, closeHandle, {namedEvent});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "closes the original named event handle");
    result = invoke(
        memory, callerStack, dispatcher, resetEvent, {openedEvent});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "an opened event remains valid after the original handle closes");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject, {duplicateEvent, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "ResetEvent through one handle updates all named event handles");
    result = invoke(memory, callerStack, dispatcher, closeHandle, {openedEvent});
    result = invoke(memory, callerStack, dispatcher, closeHandle, {duplicateEvent});
    ok &= expect(memory.writeBytes(kOutputAddress, sharedName),
                 "restores the ANSI name for the final event-open check");
    result = invoke(
        memory, callerStack, dispatcher, openEventA,
        {0x001F0003U, 0U, kOutputAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorFileNotFound,
                 "the named event disappears after its final handle closes");

    ok &= expect(memory.writeBytes(kOutputAddress, sharedName),
                 "restores the ANSI name for named mutex tests");
    result = invoke(
        memory, callerStack, dispatcher, createMutex,
        {0U, 0U, kOutputAddress});
    const auto namedMutex = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && namedMutex != 0U,
                 "CreateMutexA creates a named mutex");
    ok &= expect(memory.writeBytes(kOutputAddress, sharedNameWide),
                 "writes the UTF-16 mutex name");
    result = invoke(
        memory, callerStack, dispatcher, openEventW,
        {0x001F0003U, 0U, kOutputAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorInvalidHandle,
                 "OpenEventW rejects a name occupied by a mutex");
    result = invoke(
        memory, callerStack, dispatcher, openMutexW,
        {0x001F0001U, 0U, kOutputAddress});
    const auto openedMutex = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && openedMutex != 0U &&
                     openedMutex != namedMutex,
                 "OpenMutexW returns a distinct handle to the named mutex");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject, {namedMutex, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "the named mutex can be acquired through its first handle");
    result = invoke(
        memory, callerStack, dispatcher, releaseMutex, {openedMutex});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "mutex ownership is shared across opened handles");
    result = invoke(memory, callerStack, dispatcher, closeHandle, {namedMutex});
    result = invoke(memory, callerStack, dispatcher, closeHandle, {openedMutex});
    ok &= expect(memory.writeBytes(kOutputAddress, sharedName),
                 "restores the ANSI name for the final mutex-open check");
    result = invoke(
        memory, callerStack, dispatcher, openMutexA,
        {0x001F0001U, 0U, kOutputAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorFileNotFound,
                 "the named mutex disappears after its final handle closes");

    ok &= expect(memory.writeBytes(kOutputAddress, sharedName),
                 "restores the ANSI name for named semaphore tests");
    result = invoke(
        memory, callerStack, dispatcher, createSemaphore,
        {0U, 1U, 2U, kOutputAddress});
    const auto namedSemaphore = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && namedSemaphore != 0U,
                 "CreateSemaphoreA creates a named counting semaphore");
    ok &= expect(memory.writeBytes(kOutputAddress, sharedNameWide),
                 "writes the UTF-16 semaphore name");
    result = invoke(
        memory, callerStack, dispatcher, openSemaphoreW,
        {0x001F0003U, 0U, kOutputAddress});
    const auto openedSemaphore = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && openedSemaphore != 0U &&
                     openedSemaphore != namedSemaphore,
                 "OpenSemaphoreW returns a distinct handle to the named semaphore");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {openedSemaphore, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "a wait through one semaphore handle consumes shared count");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {namedSemaphore, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "another semaphore handle observes the consumed permit");
    result = invoke(
        memory, callerStack, dispatcher, releaseSemaphore,
        {openedSemaphore, 1U, 0U});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "ReleaseSemaphore through an opened handle updates shared state");
    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {namedSemaphore, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "the original semaphore handle observes the released permit");
    result = invoke(
        memory, callerStack, dispatcher, closeHandle, {namedSemaphore});
    result = invoke(
        memory, callerStack, dispatcher, closeHandle, {openedSemaphore});
    ok &= expect(memory.writeBytes(kOutputAddress, sharedName),
                 "restores the ANSI name for the final semaphore-open check");
    result = invoke(
        memory, callerStack, dispatcher, openSemaphoreA,
        {0x001F0003U, 0U, kOutputAddress});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kEventErrorFileNotFound,
                 "the named semaphore disappears after its final handle closes");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
