#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/Win32ThreadApi.hpp"

#include <array>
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
using wincompat::runtime::GuestThreadScheduler32;
using wincompat::runtime::VirtualFileSystem;
using wincompat::runtime::Win32ApiEnvironment;

constexpr std::uint32_t kIatAddress = 0x3000U;
constexpr std::uint32_t kChildIatAddress = 0x3004U;
constexpr std::uint32_t kCurrentThreadIatAddress = 0x3008U;
constexpr std::uint32_t kCallerCode = 0x4000U;
constexpr std::uint32_t kNormalThreadCode = 0x6000U;
constexpr std::uint32_t kExitThreadCode = 0x6010U;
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
        0x6AU, 0x4DU,                             // push 77
        0xFFU, 0x15U, 0x04U, 0x30U, 0x00U, 0x00U, // call [0x3004]
        0x0FU, 0x0BU                              // ud2: must not run
    };
    ok &= expect(memory.map(kIatAddress, 12U,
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

    const std::array<GuestCodeRegion32, 2U> threadCodeRegions{{
        {kNormalThreadCode, static_cast<std::uint32_t>(normalThreadCode.size())},
        {kExitThreadCode, static_cast<std::uint32_t>(exitThreadCode.size())}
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
    ok &= expect(threads.success && threads.apiCount == 4U,
                 "installs four thread-control APIs");

    const auto createThread = resolveAddress(registry, "CreateThread");
    const auto exitThread = resolveAddress(registry, "ExitThread");
    const auto getExitCode = resolveAddress(registry, "GetExitCodeThread");
    const auto waitForObject = resolveAddress(registry, "WaitForSingleObject");
    const auto closeHandle = resolveAddress(registry, "CloseHandle");
    const auto getCurrentThreadId = resolveAddress(registry, "GetCurrentThreadId");
    ok &= expect(createThread != 0U && exitThread != 0U &&
                     getExitCode != 0U && waitForObject != 0U &&
                     closeHandle != 0U && getCurrentThreadId != 0U,
                 "resolves thread APIs and shared CloseHandle");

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

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
