#include "wincompat/runtime/Win32ThreadApi64.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {
bool read32(const wincompat::cpu::Memory64& memory, std::uint64_t address,
            std::uint32_t& value) {
    std::array<std::uint8_t, 4U> bytes{};
    if (!memory.readBytes(address, bytes)) return false;
    value = static_cast<std::uint32_t>(bytes[0U]) |
        (static_cast<std::uint32_t>(bytes[1U]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2U]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3U]) << 24U);
    return true;
}
bool expect(bool value, const char* message) {
    if (!value) std::cerr << "FAILED: " << message << '\n';
    return value;
}
std::uint64_t get(const wincompat::cpu::CpuState64& state,
                  wincompat::cpu::Register64 reg) {
    return state.registers[wincompat::cpu::registerIndex(reg)];
}
void set(wincompat::cpu::CpuState64& state,
         wincompat::cpu::Register64 reg, std::uint64_t value) {
    state.registers[wincompat::cpu::registerIndex(reg)] = value;
}
std::uint64_t resolve(const wincompat::runtime::ApiRegistry& registry,
                      const char* name) {
    wincompat::pe::ImportedSymbol symbol{};
    symbol.name = name;
    const auto found = registry.resolve("kernel32.dll", symbol);
    return found.status == wincompat::runtime::ApiLookupStatus::found
        ? found.guestAddress : 0U;
}
}

int main() {
    using namespace wincompat;
    using namespace wincompat::runtime;
    using namespace wincompat::cpu;
    bool ok = true;
    {
        ApiRegistry rollbackRegistry;
        ok &= expect(rollbackRegistry.registerFunction("kernel32.dll", "Probe", 0x1234U),
                     "registers API export for targeted rollback test");
        ok &= expect(!rollbackRegistry.unregisterFunction("kernel32.dll", "Probe", 0x9999U),
                     "refuses to remove an export whose address changed");
        ok &= expect(!rollbackRegistry.unregisterModuleIfEmpty("kernel32.dll") &&
                         rollbackRegistry.hasModule("kernel32.dll"),
                     "preserves a module that still owns exports");
        ok &= expect(rollbackRegistry.unregisterFunction("KERNEL32.DLL", "Probe", 0x1234U),
                     "removes a function export by normalized module and expected address");
        ok &= expect(rollbackRegistry.unregisterModuleIfEmpty("kernel32.dll") &&
                         rollbackRegistry.moduleCount() == 0U,
                     "removes a newly-created module after its last export is rolled back");
        ok &= expect(rollbackRegistry.registerModule("kernelbase.dll") &&
                         rollbackRegistry.registerOrdinal("kernelbase.dll", 7U, 0x5678U),
                     "registers ordinal export for rollback test");
        ok &= expect(rollbackRegistry.unregisterOrdinal("kernelbase.dll", 7U, 0x5678U) &&
                         rollbackRegistry.unregisterModuleIfEmpty("kernelbase.dll"),
                     "removes ordinal export and then its empty module");
    }
    cpu::Memory64 memory(0x100000U);
    constexpr std::uint64_t code = 0x0000000140000000ULL;
    constexpr std::uint64_t thunk = 0x0000000050000000ULL;
    constexpr std::uint64_t stack = 0x0000000060000000ULL;
    constexpr std::uint64_t exitAddress = 0x0000000070000000ULL;
    constexpr std::uint64_t output = stack + 0x300U;
    const std::uint64_t exitThreadThunk = thunk + 0x200U + 4U * 16U;
    std::array<std::uint8_t, 19U> threadCode{
        0xB9U, 0x56U, 0x34U, 0x00U, 0x00U,             // mov ecx, 0x3456
        0x48U, 0xB8U,                                  // mov rax, imm64
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        0xFFU, 0xD0U,                                  // call rax
        0x0FU, 0x0BU                                   // ud2 if ExitThread returns
    };
    for (std::size_t i = 0U; i < sizeof(exitThreadThunk); ++i)
        threadCode[7U + i] = static_cast<std::uint8_t>(exitThreadThunk >> (i * 8U));
    ok &= expect(memory.map(code, threadCode.size(), {true, true, false}) &&
                     memory.writeBytes(code, threadCode) &&
                     memory.protect(code, threadCode.size(), {true, false, true}),
                 "maps x64 guest code that calls the ExitThread thunk");
    ok &= expect(memory.map(stack, 0x1000U, {true, true, false}),
                 "maps API caller stack and output storage");

    ApiRegistry registry;
    GuestApiDispatcher64 dispatcher;
    Win32ApiEnvironment64 environment(42U, 1U);
    const std::array<GuestCodeRegion64, 1U> regions{{{code, threadCode.size()}}};
    GuestThreadScheduler64 scheduler(memory, dispatcher, regions, exitAddress);
    ok &= expect(scheduler.valid(), "creates x64 worker scheduler");
    const auto core = registerCoreWin32Apis64(
        registry, dispatcher, memory, environment, thunk);
    ok &= expect(core.success, "registers core x64 APIs");
    const auto threads = registerThreadWin32Apis64(
        registry, dispatcher, memory, environment, scheduler, thunk + 0x200U);
    ok &= expect(threads.success && threads.apiCount == kThreadWin32Api64Count,
                 "registers initial x64 thread API handlers");
    const auto waitAddress = resolve(registry, "WaitForSingleObject");
    ok &= expect(waitAddress == thunk + 0x200U + 3U * 16U,
                 "registers WaitForSingleObject in the dedicated yield thunk slot");


    constexpr std::uint64_t rsp = stack + 0x100U;
    constexpr std::uint64_t returnAddress = code;
    ok &= expect(memory.write64(rsp, returnAddress) &&
                     memory.write64(rsp + 0x28U, 0U) &&
                     memory.write64(rsp + 0x30U, output),
                 "writes Windows x64 stack arguments for CreateThread");
    CpuState64 state{};
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, 0U);
    set(state, cpu::Register64::rdx, 0U);
    set(state, cpu::Register64::r8, code);
    set(state, cpu::Register64::r9, 0x1234U);
    const auto create = dispatcher.dispatch(
        resolve(registry, "CreateThread"), state, memory, exitAddress);
    const auto handle = static_cast<std::uint32_t>(get(state, cpu::Register64::rax));
    std::uint32_t writtenId = 0U;
    ok &= expect(create.success && handle != 0U &&
                     read32(memory, output, writtenId) && writtenId == handle,
                 "CreateThread returns a handle and writes the thread ID");

    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares oversized-handle GetExitCodeThread call");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, 0x100000000ULL | handle);
    set(state, cpu::Register64::rdx, output);
    const auto oversizedQuery = dispatcher.dispatch(
        resolve(registry, "GetExitCodeThread"), state, memory, exitAddress);
    ok &= expect(oversizedQuery.success && get(state, cpu::Register64::rax) == 0U &&
                     environment.lastError() == 6U,
                 "GetExitCodeThread rejects oversized handles instead of truncating");

    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares oversized-handle CloseHandle call");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, 0x100000000ULL | handle);
    const auto oversizedClose = dispatcher.dispatch(
        resolve(registry, "CloseHandle"), state, memory, exitAddress);
    ok &= expect(oversizedClose.success && get(state, cpu::Register64::rax) == 0U &&
                     environment.lastError() == 6U,
                 "CloseHandle rejects oversized handles instead of truncating");

    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares invalid-handle WaitForSingleObject call");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, 0xFFFFFFFFU);
    set(state, cpu::Register64::rdx, 0xFFFFFFFFU);
    const auto invalidWait = dispatcher.dispatch(
        waitAddress, state, memory, exitAddress);
    ok &= expect(invalidWait.success && get(state, cpu::Register64::rax) == 0xFFFFFFFFU &&
                     environment.lastError() == 6U,
                 "WaitForSingleObject reports invalid handles");

    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares primary-thread wait return address");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, handle);
    set(state, cpu::Register64::rdx, 0xFFFFFFFFU);
    const auto primaryWait = dispatcher.dispatch(waitAddress, state, memory, exitAddress);
    ok &= expect(primaryWait.success && primaryWait.yielded &&
                     get(state, cpu::Register64::rax) == 0xFFFFFFFFU,
                 "yields the primary context when it waits on a live worker");

    scheduler.cancelPrimaryWait();
    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares zero-timeout wait return address");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, handle);
    set(state, cpu::Register64::rdx, 0U);
    const auto zeroWait = dispatcher.dispatch(waitAddress, state, memory, exitAddress);
    ok &= expect(zeroWait.success && !zeroWait.yielded &&
                     get(state, cpu::Register64::rax) == 258U,
                 "returns WAIT_TIMEOUT immediately for a live target and zero timeout");

    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares finite-timeout wait return address");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, handle);
    set(state, cpu::Register64::rdx, 100U);
    const auto finiteWait = dispatcher.dispatch(waitAddress, state, memory, exitAddress);
    ok &= expect(finiteWait.success && finiteWait.yielded &&
                     get(state, cpu::Register64::rax) == 0xFFFFFFFFU &&
                     scheduler.primaryThreadBlocked(),
                 "parks the primary context for a finite virtual-time wait");
    ok &= expect(scheduler.advanceVirtualTime(99U) &&
                     scheduler.primaryThreadBlocked(),
                 "does not expire a finite wait before its deadline");
    ok &= expect(scheduler.advanceVirtualTime(1U) &&
                     !scheduler.primaryThreadBlocked() &&
                     scheduler.consumePrimaryThreadWake() &&
                     scheduler.consumePrimaryThreadWakeResult() == 258U,
                 "publishes WAIT_TIMEOUT when virtual time reaches the deadline");


    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares GetExitCodeThread return address");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, handle);
    set(state, cpu::Register64::rdx, output);
    const auto query = dispatcher.dispatch(
        resolve(registry, "GetExitCodeThread"), state, memory, exitAddress);
    std::uint32_t exitCode = 0U;
    ok &= expect(query.success && get(state, cpu::Register64::rax) == 1U &&
                     read32(memory, output, exitCode) &&
                     exitCode == kGuestThreadStillActive64,
                 "GetExitCodeThread reports STILL_ACTIVE before execution");

    state = {};
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, 0x3456U);
    const auto exitThread = dispatcher.dispatch(
        resolve(registry, "ExitThread"), state, memory, exitAddress);
    ok &= expect(exitThread.success && state.rip == exitAddress &&
                     get(state, cpu::Register64::rsp) == rsp &&
                     get(state, cpu::Register64::rax) == 0x3456U,
                 "ExitThread transfers to the scheduler exit sentinel without returning");

    const auto step = scheduler.runNextQuantum(100U);
    ok &= expect(step.ranThread && step.threadId == handle &&
                     step.state == GuestThreadState64::terminated,
                 "scheduler executes the created worker to completion");

    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares completed exit-code query");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, handle);
    set(state, cpu::Register64::rdx, output);
    const auto completed = dispatcher.dispatch(
        resolve(registry, "GetExitCodeThread"), state, memory, exitAddress);
    exitCode = 99U;
    ok &= expect(completed.success && read32(memory, output, exitCode) &&
                     exitCode == 0x3456U,
                 "guest machine code calls ExitThread and preserves its exit code");
    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares already-completed wait return address");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, handle);
    set(state, cpu::Register64::rdx, 0U);
    const auto completedWait = dispatcher.dispatch(waitAddress, state, memory, exitAddress);
    ok &= expect(completedWait.success && get(state, cpu::Register64::rax) == 0U,
                 "returns WAIT_OBJECT_0 for a completed target even with zero timeout");


    state = {};
    ok &= expect(memory.write64(rsp, returnAddress),
                 "prepares CloseHandle return address");
    set(state, cpu::Register64::rsp, rsp);
    set(state, cpu::Register64::rcx, handle);
    const auto close = dispatcher.dispatch(
        resolve(registry, "CloseHandle"), state, memory, exitAddress);
    ok &= expect(close.success && get(state, cpu::Register64::rax) == 1U,
                 "CloseHandle closes the completed worker handle");

    std::string shutdownError;
    ok &= expect(scheduler.shutdown(shutdownError),
                 "shuts down scheduler cleanly");

    {
        cpu::Memory64 waitMemory(0x20000U);
        constexpr std::uint64_t waitCode = 0x0000000141000000ULL;
        constexpr std::uint64_t waitThunkBase = 0x0000000051000000ULL;
        constexpr std::uint64_t waitExitAddress = 0x0000000071000000ULL;
        constexpr std::uint64_t waitTargetCode = waitCode;
        constexpr std::uint64_t waitCallerCode = waitCode + 0x20U;
        std::array<std::uint8_t, 0x40U> guestBytes{};
        guestBytes.fill(0x90U);
        const std::array<std::uint8_t, 6U> targetBytes{
            0xB8U, 0x77U, 0x00U, 0x00U, 0x00U, 0xC3U
        };
        std::copy(targetBytes.begin(), targetBytes.end(), guestBytes.begin());
        ok &= expect(waitMemory.map(waitCode, guestBytes.size(), {true, true, false}) &&
                         waitMemory.writeBytes(waitCode, guestBytes) &&
                         waitMemory.protect(waitCode, guestBytes.size(), {true, false, true}),
                     "maps guest target and WaitForSingleObject caller code");
        const runtime::GuestCodeRegion64 waitRegion{waitCode, guestBytes.size()};
        runtime::GuestApiDispatcher64 waitDispatcher;
        runtime::GuestThreadScheduler64 waitScheduler(
            waitMemory, waitDispatcher,
            std::span<const runtime::GuestCodeRegion64>(&waitRegion, 1U),
            waitExitAddress, 84U, 0x4000U, 0x70020000ULL);
        Win32ApiEnvironment64 waitEnvironment(84U, 84U);
        ApiRegistry waitRegistry;
        const auto waitApis = registerThreadWin32Apis64(
            waitRegistry, waitDispatcher, waitMemory, waitEnvironment,
            waitScheduler, waitThunkBase);
        const auto actualWaitAddress = resolve(waitRegistry, "WaitForSingleObject");
        ok &= expect(waitApis.success && actualWaitAddress != 0U,
                     "registers the real WaitForSingleObject API thunk");
        std::uint32_t createError = 0U;
        std::array<std::uint8_t, 27U> callerBytes{
            0xB9U, 0U, 0U, 0U, 0U,                    // mov ecx, target handle (patched below)
            0xBAU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,        // mov edx, INFINITE
            0x48U, 0xB8U,                             // mov rax, wait thunk
            0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
            0xFFU, 0xD0U,                             // call rax
            0xC3U                                     // ret
        };
        for (std::size_t i = 0U; i < sizeof(actualWaitAddress); ++i)
            callerBytes[12U + i] =
                static_cast<std::uint8_t>(actualWaitAddress >> (i * 8U));
        ok &= expect(waitMemory.protect(
                         waitCode, guestBytes.size(), {true, true, false}) &&
                         waitMemory.writeBytes(waitCallerCode, callerBytes),
                     "writes guest wait caller before creating workers");
        std::uint32_t waiterId = 0U;
        ok &= expect(waitScheduler.createThread(
                         waitCallerCode, 0U, waiterId, createError),
                     "creates guest waiter first for deterministic scheduling");
        std::uint32_t targetId = 0U;
        ok &= expect(waitScheduler.createThread(
                         waitTargetCode, 0U, targetId, createError),
                     "creates target worker for real wait-thunk integration");
        for (std::size_t i = 0U; i < sizeof(targetId); ++i)
            callerBytes[1U + i] = static_cast<std::uint8_t>(targetId >> (i * 8U));
        ok &= expect(waitMemory.writeBytes(waitCallerCode, callerBytes) &&
                         waitMemory.protect(
                             waitCode, guestBytes.size(), {true, false, true}),
                     "patches target handle and seals guest wait caller code");

        auto waitStep = waitScheduler.runNextQuantum(64U);
        GuestThreadInfo64 waiterInfo{};
        ok &= expect(waitStep.ranThread && waitStep.threadId == waiterId &&
                         waitStep.state == GuestThreadState64::blocked &&
                         waitScheduler.getThreadInfo(waiterId, waiterInfo, createError) &&
                         waiterInfo.state == GuestThreadState64::blocked,
                     "real WaitForSingleObject thunk blocks the guest caller");
        waitStep = waitScheduler.runNextQuantum(64U);
        ok &= expect(waitStep.ranThread && waitStep.threadId == targetId &&
                         waitStep.state == GuestThreadState64::terminated,
                     "target worker exits while caller is blocked in real wait API");
        waitStep = waitScheduler.runNextQuantum(64U);
        ok &= expect(waitStep.ranThread && waitStep.threadId == waiterId &&
                         waitStep.state == GuestThreadState64::terminated &&
                         waitScheduler.getThreadInfo(waiterId, waiterInfo, createError) &&
                         waiterInfo.exitCode == 0U,
                     "real wait API resumes guest caller with WAIT_OBJECT_0");

        std::string waitShutdownError;
        ok &= expect(waitScheduler.shutdown(waitShutdownError),
                     "shuts down real wait-thunk integration scheduler");
    }
    // Force failure at every dispatcher/export registration boundary using
    // a fresh, valid scheduler so the failure matrix is independent of teardown.
    cpu::Memory64 failureMemory(0x100000U);
    constexpr std::uint64_t failureCode = 0x0000000142000000ULL;
    constexpr std::uint64_t failureThunk = 0x0000000053000000ULL;
    const std::array<std::uint8_t, 1U> failureCodeBytes{0xC3U};
    ok &= expect(failureMemory.map(failureCode, failureCodeBytes.size(),
                                   {true, true, false}) &&
                     failureMemory.writeBytes(failureCode, failureCodeBytes) &&
                     failureMemory.protect(failureCode, failureCodeBytes.size(),
                                           {true, false, true}),
                 "maps executable code for API rollback fault-injection scheduler");
    GuestApiDispatcher64 failureDispatcher;
    ApiRegistry failureRegistry;
    constexpr std::uint64_t failureCoreThunk = 0x0000000052000000ULL;
    const auto failureCore = registerCoreWin32Apis64(
        failureRegistry, failureDispatcher, failureMemory, environment,
        failureCoreThunk);
    ok &= expect(failureCore.success,
                 "registers core APIs in the isolated thread rollback registry");
    const std::array<GuestCodeRegion64, 1U> failureRegions{{
        {failureCode, failureCodeBytes.size()}
    }};
    GuestThreadScheduler64 failureScheduler(
        failureMemory, failureDispatcher, failureRegions, exitAddress);
    ok &= expect(failureScheduler.valid(),
                 "creates scheduler for thread API rollback fault injection");
    for (std::size_t failAt = 0U; failAt < 15U; ++failAt) {
        const auto failure = registerThreadWin32Apis64(
            failureRegistry, failureDispatcher, failureMemory, environment,
            failureScheduler, failureThunk, failAt);
        ok &= expect(!failure.success &&
                         !failureMemory.canRead(failureThunk, 1U) &&
                         failureRegistry.hasModule("kernel32.dll") &&
                         failureRegistry.hasModule("kernelbase.dll") &&
                         resolve(failureRegistry, "CreateThread") == 0U,
                     "thread API registration failure rolls back only its exports and thunk mapping");
        for (std::size_t i = 0U; i < kThreadWin32Api64Count; ++i) {
            ok &= expect(!failureDispatcher.hasHandler(
                             failureThunk + static_cast<std::uint64_t>(i) * 16U),
                         "thread API registration failure removes every dispatcher handler");
        }
    }
    std::string failureShutdownError;
    ok &= expect(failureScheduler.shutdown(failureShutdownError),
                 "shuts down fault-injection scheduler cleanly");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
