#include "wincompat/runtime/Win32FileApi.hpp"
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
using wincompat::runtime::GuestThreadInfo32;
using wincompat::runtime::GuestThreadScheduler32;
using wincompat::runtime::VirtualFileSystem;
using wincompat::runtime::Win32ApiEnvironment;

constexpr std::uint32_t kIatAddress = 0x3000U;
constexpr std::uint32_t kChildIatAddress = 0x3004U;
constexpr std::uint32_t kCurrentThreadIatAddress = 0x3008U;
constexpr std::uint32_t kChildSwitchIatAddress = 0x300CU;
constexpr std::uint32_t kSleepExIatAddress = 0x3010U;
constexpr std::uint32_t kSetLastErrorIatAddress = 0x3014U;
constexpr std::uint32_t kWaitSingleExIatAddress = 0x3018U;
constexpr std::uint32_t kWaitMultipleExIatAddress = 0x301CU;
constexpr std::uint32_t kTlsGetValueIatAddress = 0x3020U;
constexpr std::uint32_t kTlsSetValueIatAddress = 0x3024U;
constexpr std::uint32_t kTlsThreadCode = 0x6100U;
constexpr std::uint32_t kCallerCode = 0x4000U;
constexpr std::uint32_t kNormalThreadCode = 0x6000U;
constexpr std::uint32_t kExitThreadCode = 0x6010U;
constexpr std::uint32_t kSwitchThreadCode = 0x6020U;
constexpr std::uint32_t kSleepExThreadCode = 0x6040U;
constexpr std::uint32_t kApcCallbackCode = 0x6060U;
constexpr std::uint32_t kWaitSingleExThreadCode = 0x6070U;
constexpr std::uint32_t kWaitMultipleExThreadCode = 0x6090U;
constexpr std::uint32_t kOutputAddress = 0x5000U;
constexpr std::uint32_t kCoreThunkBase = 0x7000U;
constexpr std::uint32_t kFileThunkBase = 0x7200U;
constexpr std::uint32_t kThreadThunkBase = 0x7400U;
constexpr std::uint32_t kStackBase = 0x8000U;
constexpr std::uint32_t kStackSize = 4096U;
constexpr std::uint32_t kStackTop = kStackBase + kStackSize;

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

    const std::vector<std::uint8_t> callerCode{
        0xFFU, 0x15U, 0x00U, 0x30U, 0x00U, 0x00U, // call [0x3000]
        0x90U
    };
    const std::vector<std::uint8_t> normalThreadCode{
        0xFFU, 0x15U, 0x08U, 0x30U, 0x00U, 0x00U, // call [0x3008]
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    const std::vector<std::uint8_t> exitThreadCode{
        0x68U, 0x4DU, 0x00U, 0x00U, 0x00U,        // push 77
        0xFFU, 0x15U, 0x04U, 0x30U, 0x00U, 0x00U, // call [0x3004]
        0x0FU, 0x0BU                              // ud2: must not run
    };
    const std::vector<std::uint8_t> switchThreadCode{
        0xFFU, 0x15U, 0x0CU, 0x30U, 0x00U, 0x00U, // call [0x300c]
        0xB8U, 0x7BU, 0x00U, 0x00U, 0x00U,        // mov eax,123
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    const std::vector<std::uint8_t> sleepExThreadCode{
        0x68U, 0x01U, 0x00U, 0x00U, 0x00U,        // push TRUE (alertable)
        0x68U, 0xE8U, 0x03U, 0x00U, 0x00U,        // push 1000 ms
        0xFFU, 0x15U, 0x10U, 0x30U, 0x00U, 0x00U, // call [0x3010]
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    const std::vector<std::uint8_t> apcCallbackCode{
        0x68U, 0x2AU, 0x00U, 0x00U, 0x00U,        // push 42
        0xFFU, 0x15U, 0x14U, 0x30U, 0x00U, 0x00U, // call [0x3014]
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    const std::vector<std::uint8_t> waitSingleExThreadCode{
        0x8BU, 0x44U, 0x24U, 0x04U,               // mov eax,[esp+4]
        0x68U, 0x01U, 0x00U, 0x00U, 0x00U,        // push TRUE (alertable)
        0x68U, 0xE8U, 0x03U, 0x00U, 0x00U,        // push 1000 ms
        0x50U,                                    // push eax (wait handle)
        0xFFU, 0x15U, 0x18U, 0x30U, 0x00U, 0x00U, // call [0x3018]
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    const std::vector<std::uint8_t> waitMultipleExThreadCode{
        0x68U, 0x01U, 0x00U, 0x00U, 0x00U,        // push TRUE (alertable)
        0x68U, 0xE8U, 0x03U, 0x00U, 0x00U,        // push 1000 ms
        0x68U, 0x01U, 0x00U, 0x00U, 0x00U,        // push TRUE (wait all)
        0x68U, 0x00U, 0x50U, 0x00U, 0x00U,        // push handles array
        0x68U, 0x01U, 0x00U, 0x00U, 0x00U,        // push count=1
        0xFFU, 0x15U, 0x1CU, 0x30U, 0x00U, 0x00U, // call [0x301c]
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    const std::vector<std::uint8_t> tlsThreadCode{
        0x8BU, 0x4CU, 0x24U, 0x04U,               // mov ecx,[esp+4] (TLS index)
        0x68U, 0x22U, 0x22U, 0x00U, 0x00U,        // push 0x2222 (thread-local value)
        0x51U,                                    // push ecx (index)
        0xFFU, 0x15U, 0x24U, 0x30U, 0x00U, 0x00U, // call [TlsSetValue]
        0x51U,                                    // push ecx (index)
        0xFFU, 0x15U, 0x20U, 0x30U, 0x00U, 0x00U, // call [TlsGetValue]
        0xC2U, 0x04U, 0x00U                       // ret 4
    };
    ok &= expect(memory.map(kIatAddress, 64U,
                            MemoryPermissions{true, true, false}),
                 "maps caller and child IAT slots");
    ok &= expect(memory.map(kOutputAddress, 16U,
                            MemoryPermissions{true, true, false}),
                 "maps writable thread result storage");
    ok &= expect(mapCode(memory, kCallerCode, callerCode),
                 "maps the API caller code");
    ok &= expect(mapCode(memory, kNormalThreadCode, normalThreadCode),
                 "maps a normal thread start routine");
    ok &= expect(mapCode(memory, kExitThreadCode, exitThreadCode),
                 "maps an ExitThread start routine");
    ok &= expect(mapCode(memory, kSwitchThreadCode, switchThreadCode),
                 "maps a SwitchToThread start routine");
    ok &= expect(mapCode(memory, kSleepExThreadCode, sleepExThreadCode),
                 "maps a SleepEx start routine");
    ok &= expect(mapCode(memory, kApcCallbackCode, apcCallbackCode),
                 "maps an APC callback routine");
    ok &= expect(mapCode(memory, kWaitSingleExThreadCode, waitSingleExThreadCode),
                 "maps a WaitForSingleObjectEx start routine");
    ok &= expect(mapCode(memory, kWaitMultipleExThreadCode, waitMultipleExThreadCode),
                 "maps a WaitForMultipleObjectsEx start routine");
    ok &= expect(mapCode(memory, kTlsThreadCode, tlsThreadCode),
                 "maps a child routine that writes and reads its TLS slot");

    const std::array<GuestCodeRegion32, 8U> threadCodeRegions{{
        {kNormalThreadCode, static_cast<std::uint32_t>(normalThreadCode.size())},
        {kExitThreadCode, static_cast<std::uint32_t>(exitThreadCode.size())},
        {kSwitchThreadCode, static_cast<std::uint32_t>(switchThreadCode.size())},
        {kSleepExThreadCode, static_cast<std::uint32_t>(sleepExThreadCode.size())},
        {kApcCallbackCode, static_cast<std::uint32_t>(apcCallbackCode.size())},
        {kWaitSingleExThreadCode, static_cast<std::uint32_t>(waitSingleExThreadCode.size())},
        {kWaitMultipleExThreadCode, static_cast<std::uint32_t>(waitMultipleExThreadCode.size())},
        {kTlsThreadCode, static_cast<std::uint32_t>(tlsThreadCode.size())}
    }};
    GuestThreadScheduler32 scheduler(
        memory, dispatcher, threadCodeRegions, 77U, 64U * 1024U, 0x70000000U);
    ok &= expect(scheduler.valid(), "creates the guest thread scheduler");

    const auto core = wincompat::runtime::registerCoreWin32Apis(
        registry, dispatcher, memory, environment, kCoreThunkBase);
    ok &= expect(core.success, "installs core APIs");
    VirtualFileSystem fileSystem;
    const auto files = wincompat::runtime::registerFileWin32Apis(
        registry, dispatcher, memory, environment, fileSystem,
        kFileThunkBase, &scheduler);
    ok &= expect(files.success, "installs shared CloseHandle with thread support");
    const auto threads = wincompat::runtime::registerThreadWin32Apis(
        registry, dispatcher, memory, environment, scheduler, kThreadThunkBase);
    ok &= expect(threads.success && threads.apiCount == 15U,
                 "installs thread, scheduling, APC, and alertable wait APIs");

    const auto createThread = resolveAddress(registry, "CreateThread");
    const auto exitThread = resolveAddress(registry, "ExitThread");
    const auto getExitCode = resolveAddress(registry, "GetExitCodeThread");
    const auto waitForObject = resolveAddress(registry, "WaitForSingleObject");
    const auto closeHandle = resolveAddress(registry, "CloseHandle");
    const auto switchToThread = resolveAddress(registry, "SwitchToThread");
    const auto sleep = resolveAddress(registry, "Sleep");
    const auto queueUserApc = resolveAddress(registry, "QueueUserAPC");
    const auto sleepEx = resolveAddress(registry, "SleepEx");
    const auto waitSingleEx = resolveAddress(registry, "WaitForSingleObjectEx");
    const auto waitMultipleEx = resolveAddress(registry, "WaitForMultipleObjectsEx");
    const auto tlsAlloc = resolveAddress(registry, "TlsAlloc");
    const auto tlsFree = resolveAddress(registry, "TlsFree");
    const auto tlsGetValue = resolveAddress(registry, "TlsGetValue");
    const auto tlsSetValue = resolveAddress(registry, "TlsSetValue");
    const auto setLastError = resolveAddress(registry, "SetLastError");
    const auto getCurrentThreadId = resolveAddress(registry, "GetCurrentThreadId");
    ok &= expect(createThread != 0U && exitThread != 0U &&
                     getExitCode != 0U && waitForObject != 0U &&
                     closeHandle != 0U && getCurrentThreadId != 0U &&
                     switchToThread != 0U && sleep != 0U &&
                     queueUserApc != 0U && sleepEx != 0U &&
                     waitSingleEx != 0U && waitMultipleEx != 0U &&
                     tlsAlloc != 0U && tlsFree != 0U &&
                     tlsGetValue != 0U && tlsSetValue != 0U &&
                     setLastError != 0U,
                 "resolves thread, scheduling, APC, and core APIs");
    ok &= expect(memory.write32(kSleepExIatAddress, sleepEx) &&
                     memory.write32(kSetLastErrorIatAddress, setLastError) &&
                     memory.write32(kWaitSingleExIatAddress, waitSingleEx) &&
                     memory.write32(kWaitMultipleExIatAddress, waitMultipleEx),
                 "binds SleepEx, alertable waits, and APC callback API slots");

    ok &= expect(memory.write32(
                     kCurrentThreadIatAddress, getCurrentThreadId),
                 "binds the child GetCurrentThreadId import");
    auto result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kNormalThreadCode, 0xBEEFU, 0U, kOutputAddress});
    const auto firstHandle = reg(result.state, Register32::eax);
    std::uint32_t storedThreadId = 0U;
    ok &= expect(result.completed() && firstHandle != 0U &&
                     memory.read32(kOutputAddress, storedThreadId) &&
                     storedThreadId == firstHandle,
                 "CreateThread creates a thread and writes its ID");

    result = invoke(memory, callerStack, dispatcher, getExitCode,
                    {firstHandle, kOutputAddress});
    std::uint32_t exitCode = 0U;
    ok &= expect(result.completed() &&
                     memory.read32(kOutputAddress, exitCode) &&
                     exitCode == wincompat::runtime::kGuestStillActive,
                 "GetExitCodeThread reports STILL_ACTIVE before completion");

    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {firstHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitTimeout,
                 "zero-timeout wait polls without running a thread");

    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {firstHandle, wincompat::runtime::kGuestInfiniteWait});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "infinite wait cooperatively schedules the target thread");
    result = invoke(memory, callerStack, dispatcher, getExitCode,
                    {firstHandle, kOutputAddress});
    ok &= expect(result.completed() &&
                     memory.read32(kOutputAddress, exitCode) &&
                     exitCode == firstHandle,
                 "GetCurrentThreadId observes the currently scheduled guest thread");

    // The child thread calls ExitThread through its own IAT slot. The UD2
    // immediately after the call proves the dispatcher terminates the slice.
    ok &= expect(memory.write32(kChildIatAddress, exitThread),
                 "binds the child ExitThread import");
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kExitThreadCode, 0U, 0U, 0U});
    const auto secondHandle = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && secondHandle != 0U,
                 "creates a second thread for explicit ExitThread");

    result = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {secondHandle, wincompat::runtime::kGuestInfiniteWait});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0,
                 "ExitThread completes the child without executing later bytes");
    result = invoke(memory, callerStack, dispatcher, getExitCode,
                    {secondHandle, kOutputAddress});
    ok &= expect(result.completed() &&
                     memory.read32(kOutputAddress, exitCode) &&
                     exitCode == 77U,
                 "ExitThread preserves the supplied exit code");

    // A guest thread calls SwitchToThread while it is running. The scheduler
    // must run the next ready worker before resuming the yielding thread.
    ok &= expect(memory.write32(kChildSwitchIatAddress, switchToThread),
                 "binds the child SwitchToThread import");
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kSwitchThreadCode, 0U, 0U, 0U});
    const auto switcherHandle = reg(result.state, Register32::eax);
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kNormalThreadCode, 0U, 0U, 0U});
    const auto yieldedWorkerHandle = reg(result.state, Register32::eax);
    const auto switchStep = scheduler.runNextQuantum(100U);
    GuestThreadInfo32 switcherInfo{};
    GuestThreadInfo32 yieldedWorkerInfo{};
    std::uint32_t threadError = 0U;
    ok &= expect(switchStep.ranThread &&
                     switchStep.threadId == switcherHandle &&
                     scheduler.getThreadInfo(switcherHandle, switcherInfo, threadError) &&
                     switcherInfo.state == wincompat::runtime::GuestThreadState32::terminated &&
                     switcherInfo.exitCode == 123U &&
                     scheduler.getThreadInfo(yieldedWorkerHandle, yieldedWorkerInfo, threadError) &&
                     yieldedWorkerInfo.state == wincompat::runtime::GuestThreadState32::terminated,
                 "SwitchToThread runs another worker before the caller resumes");

    // Sleep(0) yields one quantum; positive finite sleeps use the monotonic
    // host clock and do not busy-spin while no guest thread is ready.
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kNormalThreadCode, 0U, 0U, 0U});
    const auto sleepWorkerHandle = reg(result.state, Register32::eax);
    result = invoke(memory, callerStack, dispatcher, sleep, {0U});
    GuestThreadInfo32 sleepWorkerInfo{};
    ok &= expect(result.completed() &&
                     scheduler.getThreadInfo(sleepWorkerHandle, sleepWorkerInfo, threadError) &&
                     sleepWorkerInfo.state == wincompat::runtime::GuestThreadState32::terminated,
                 "Sleep(0) yields to a ready guest thread");

    const auto sleepStart = std::chrono::steady_clock::now();
    result = invoke(memory, callerStack, dispatcher, sleep, {2U});
    const auto sleepElapsed = std::chrono::steady_clock::now() - sleepStart;
    ok &= expect(result.completed() &&
                     sleepElapsed >= std::chrono::milliseconds(2),
                 "Sleep with a finite timeout waits on the monotonic clock");

    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kNormalThreadCode, 0U, 0U, 0U});
    const auto finiteWaitThreadHandle = reg(result.state, Register32::eax);
    const auto finiteThreadWait = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {finiteWaitThreadHandle, 1000U});
    wincompat::runtime::GuestThreadInfo32 finiteWaitInfo{};
    ok &= expect(finiteThreadWait.completed() &&
                     reg(finiteThreadWait.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0 &&
                     scheduler.getThreadInfo(
                         finiteWaitThreadHandle, finiteWaitInfo, threadError) &&
                     finiteWaitInfo.state ==
                         wincompat::runtime::GuestThreadState32::terminated,
                 "finite thread wait schedules the target until it exits");

    // QueueUserAPC must not execute immediately. The callback runs on the
    // target guest thread only when it enters SleepEx(alertable=TRUE).
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kSleepExThreadCode, 0U, 0U, 0U});
    const auto apcTargetHandle = reg(result.state, Register32::eax);
    ok &= expect(result.completed() && apcTargetHandle != 0U,
                 "creates a guest thread that enters an alertable SleepEx");

    const auto lastErrorBeforeApc = environment.lastError();
    const auto queueApcResult = invoke(
        memory, callerStack, dispatcher, queueUserApc,
        {kApcCallbackCode, apcTargetHandle, 0x1234U});
    ok &= expect(queueApcResult.completed() &&
                     reg(queueApcResult.state, Register32::eax) == 1U &&
                     environment.lastError() == lastErrorBeforeApc,
                 "QueueUserAPC queues callback without running it inline");

    const auto apcWaitResult = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {apcTargetHandle, wincompat::runtime::kGuestInfiniteWait});
    GuestThreadInfo32 apcTargetInfo{};
    const bool apcInfoFound = scheduler.getThreadInfo(
        apcTargetHandle, apcTargetInfo, threadError);
    const auto apcWaitValue = reg(apcWaitResult.state, Register32::eax);
    if (!apcWaitResult.completed() ||
        apcWaitValue != wincompat::runtime::kWaitObject0 ||
        !apcInfoFound ||
        apcTargetInfo.state !=
            wincompat::runtime::GuestThreadState32::terminated ||
        apcTargetInfo.exitCode != wincompat::runtime::kWaitIoCompletion ||
        environment.lastError() != 42U) {
        std::cerr << "APC diagnostics: completed=" << apcWaitResult.completed()
                  << " wait=" << apcWaitValue
                  << " infoFound=" << apcInfoFound
                  << " state=" << static_cast<int>(apcTargetInfo.state)
                  << " exitCode=" << apcTargetInfo.exitCode
                  << " lastError=" << environment.lastError()
                  << " threadError=" << threadError << '\n';
        if (!apcWaitResult.error.empty()) {
            std::cerr << "APC wait error: " << apcWaitResult.error << '\n';
        }
        if (!apcTargetInfo.error.empty()) {
            std::cerr << "APC thread error: " << apcTargetInfo.error << '\n';
        }
    }
    ok &= expect(apcWaitResult.completed() &&
                     apcWaitValue == wincompat::runtime::kWaitObject0 &&
                     apcInfoFound &&
                     apcTargetInfo.state ==
                         wincompat::runtime::GuestThreadState32::terminated &&
                     apcTargetInfo.exitCode ==
                         wincompat::runtime::kWaitIoCompletion &&
                     environment.lastError() == 42U,
                 "SleepEx dispatches the APC on the target thread and returns WAIT_IO_COMPLETION");

    // The APC takes precedence over an already-signaled wait target.
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kWaitSingleExThreadCode, firstHandle, 0U, 0U});
    const auto waitSingleExThreadHandle = reg(result.state, Register32::eax);
    const auto queueSingleExApc = invoke(
        memory, callerStack, dispatcher, queueUserApc,
        {kApcCallbackCode, waitSingleExThreadHandle, 0x1111U});
    const auto singleExWait = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {waitSingleExThreadHandle, wincompat::runtime::kGuestInfiniteWait});
    GuestThreadInfo32 singleExInfo{};
    ok &= expect(result.completed() && waitSingleExThreadHandle != 0U &&
                     queueSingleExApc.completed() &&
                     reg(queueSingleExApc.state, Register32::eax) == 1U &&
                     singleExWait.completed() &&
                     reg(singleExWait.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0 &&
                     scheduler.getThreadInfo(
                         waitSingleExThreadHandle, singleExInfo, threadError) &&
                     singleExInfo.exitCode ==
                         wincompat::runtime::kWaitIoCompletion &&
                     environment.lastError() == 42U,
                 "WaitForSingleObjectEx returns WAIT_IO_COMPLETION after APC dispatch");

    ok &= expect(memory.write32(kOutputAddress, firstHandle),
                 "prepares the WaitForMultipleObjectsEx handle array");
    result = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kWaitMultipleExThreadCode, 0U, 0U, 0U});
    const auto waitMultipleExThreadHandle = reg(result.state, Register32::eax);
    const auto queueMultipleExApc = invoke(
        memory, callerStack, dispatcher, queueUserApc,
        {kApcCallbackCode, waitMultipleExThreadHandle, 0x2222U});
    const auto multipleExWait = invoke(
        memory, callerStack, dispatcher, waitForObject,
        {waitMultipleExThreadHandle, wincompat::runtime::kGuestInfiniteWait});
    GuestThreadInfo32 multipleExInfo{};
    ok &= expect(result.completed() && waitMultipleExThreadHandle != 0U &&
                     queueMultipleExApc.completed() &&
                     reg(queueMultipleExApc.state, Register32::eax) == 1U &&
                     multipleExWait.completed() &&
                     reg(multipleExWait.state, Register32::eax) ==
                         wincompat::runtime::kWaitObject0 &&
                     scheduler.getThreadInfo(
                         waitMultipleExThreadHandle, multipleExInfo, threadError) &&
                     multipleExInfo.exitCode ==
                         wincompat::runtime::kWaitIoCompletion &&
                     environment.lastError() == 42U,
                 "WaitForMultipleObjectsEx returns WAIT_IO_COMPLETION after APC dispatch");

    result = invoke(memory, callerStack, dispatcher, closeHandle,
                    {finiteWaitThreadHandle});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "closes the finite-wait thread handle");
    result = invoke(memory, callerStack, dispatcher, closeHandle,
                    {switcherHandle});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "closes the SwitchToThread caller handle");
    result = invoke(memory, callerStack, dispatcher, closeHandle,
                    {yieldedWorkerHandle});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "closes the yielded worker handle");
    result = invoke(memory, callerStack, dispatcher, closeHandle,
                    {waitSingleExThreadHandle});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "closes WaitForSingleObjectEx worker handle");
    result = invoke(memory, callerStack, dispatcher, closeHandle,
                    {waitMultipleExThreadHandle});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "closes WaitForMultipleObjectsEx worker handle");
    result = invoke(memory, callerStack, dispatcher, closeHandle,
                    {sleepWorkerHandle});
    ok &= expect(result.completed() && reg(result.state, Register32::eax) == 1U,
                 "closes the Sleep worker handle");

    result = invoke(memory, callerStack, dispatcher, closeHandle,
                    {firstHandle});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) == 1U,
                 "CloseHandle closes a thread handle through the shared API");
    result = invoke(memory, callerStack, dispatcher, waitForObject,
                    {firstHandle, 0U});
    ok &= expect(result.completed() &&
                     reg(result.state, Register32::eax) ==
                         wincompat::runtime::kWaitFailed &&
                     environment.lastError() ==
                         wincompat::runtime::kGuestErrorInvalidHandle,
                 "closed thread handles are rejected by wait APIs");

    // TLS indexes are shared by the process, but values are private to
    // each guest thread. The child writes a distinct value and reads it back.
    ok &= expect(memory.write32(kTlsGetValueIatAddress, tlsGetValue) &&
                     memory.write32(kTlsSetValueIatAddress, tlsSetValue),
                 "binds the TlsGetValue and TlsSetValue child IAT slots");
    auto tlsAllocResult = invoke(memory, callerStack, dispatcher, tlsAlloc);
    const auto tlsIndex = reg(tlsAllocResult.state, Register32::eax);
    ok &= expect(tlsAllocResult.completed() &&
                     tlsIndex != wincompat::runtime::kGuestTlsOutOfIndexes,
                 "TlsAlloc reserves an available process-wide TLS index");

    auto tlsSetPrimary = invoke(
        memory, callerStack, dispatcher, tlsSetValue, {tlsIndex, 0x1111U});
    ok &= expect(tlsSetPrimary.completed() &&
                     reg(tlsSetPrimary.state, Register32::eax) == 1U,
                 "TlsSetValue stores a value for the primary thread");

    environment.setLastError(123U);
    auto tlsGetPrimary = invoke(
        memory, callerStack, dispatcher, tlsGetValue, {tlsIndex});
    ok &= expect(tlsGetPrimary.completed() &&
                     reg(tlsGetPrimary.state, Register32::eax) == 0x1111U &&
                     environment.lastError() == 0U,
                 "TlsGetValue returns the current thread's value and clears LastError");

    auto tlsChildCreate = invoke(
        memory, callerStack, dispatcher, createThread,
        {0U, 0U, kTlsThreadCode, tlsIndex, 0U, 0U});
    const auto tlsChildHandle = reg(tlsChildCreate.state, Register32::eax);
    bool tlsChildSignaled = false;
    ok &= expect(tlsChildCreate.completed() && tlsChildHandle != 0U &&
                     scheduler.waitForThread(
                         tlsChildHandle, wincompat::runtime::kGuestInfiniteWait,
                         1000U, tlsChildSignaled, threadError) &&
                     tlsChildSignaled,
                 "runs the child thread's TLS set/get sequence to completion");
    GuestThreadInfo32 tlsChildInfo{};
    ok &= expect(scheduler.getThreadInfo(
                     tlsChildHandle, tlsChildInfo, threadError) &&
                     tlsChildInfo.state ==
                         wincompat::runtime::GuestThreadState32::terminated &&
                     tlsChildInfo.exitCode == 0x2222U,
                 "child thread reads back its own independent TLS value");

    tlsGetPrimary = invoke(
        memory, callerStack, dispatcher, tlsGetValue, {tlsIndex});
    ok &= expect(tlsGetPrimary.completed() &&
                     reg(tlsGetPrimary.state, Register32::eax) == 0x1111U,
                 "child TLS writes do not overwrite the primary thread's value");

    auto tlsFreeResult = invoke(
        memory, callerStack, dispatcher, tlsFree, {tlsIndex});
    ok &= expect(tlsFreeResult.completed() &&
                     reg(tlsFreeResult.state, Register32::eax) == 1U,
                 "TlsFree releases the process-wide TLS index");
    auto invalidTlsRead = invoke(
        memory, callerStack, dispatcher, tlsGetValue, {tlsIndex});
    ok &= expect(invalidTlsRead.completed() &&
                     reg(invalidTlsRead.state, Register32::eax) == 0U &&
                     environment.lastError() ==
                         wincompat::runtime::kWin32ErrorInvalidParameter,
                 "TlsGetValue rejects a freed index with ERROR_INVALID_PARAMETER");

    auto reusedTlsResult = invoke(memory, callerStack, dispatcher, tlsAlloc);
    ok &= expect(reusedTlsResult.completed() &&
                     reg(reusedTlsResult.state, Register32::eax) == tlsIndex,
                 "TlsAlloc reuses a freed TLS index");
    static_cast<void>(invoke(
        memory, callerStack, dispatcher, tlsFree, {tlsIndex}));

    std::array<std::uint32_t, wincompat::runtime::kGuestTlsMaximumSlots>
        allocatedTlsIndexes{};
    bool allTlsIndexesAllocated = true;
    for (auto& allocatedIndex : allocatedTlsIndexes) {
        const auto allocation = invoke(
            memory, callerStack, dispatcher, tlsAlloc);
        allocatedIndex = reg(allocation.state, Register32::eax);
        allTlsIndexesAllocated = allTlsIndexesAllocated &&
            allocation.completed() &&
            allocatedIndex != wincompat::runtime::kGuestTlsOutOfIndexes;
    }
    const auto exhaustedTlsAllocation = invoke(
        memory, callerStack, dispatcher, tlsAlloc);
    ok &= expect(allTlsIndexesAllocated &&
                     exhaustedTlsAllocation.completed() &&
                     reg(exhaustedTlsAllocation.state, Register32::eax) ==
                         wincompat::runtime::kGuestTlsOutOfIndexes &&
                     environment.lastError() ==
                         wincompat::runtime::kThreadErrorNoMoreItems,
                 "TlsAlloc reports TLS_OUT_OF_INDEXES and ERROR_NO_MORE_ITEMS when all 64 slots are used");
    for (const auto allocatedIndex : allocatedTlsIndexes) {
        static_cast<void>(invoke(
            memory, callerStack, dispatcher, tlsFree, {allocatedIndex}));
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
