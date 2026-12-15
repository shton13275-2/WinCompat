#include "wincompat/runtime/GuestProcessExecution64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main() {
    using namespace wincompat;
    bool ok = true;
    constexpr std::uint64_t codeBase = 0x0000000184000000ULL;
    constexpr std::uint64_t apiThunk = 0x0000000185000000ULL;
    constexpr std::uint64_t tebBase = 0x000000007C300000ULL;
    constexpr std::uint64_t stackBase = 0x000000007D300000ULL;
    constexpr std::uint64_t stackSize = 0x1000U;
    constexpr std::uint64_t exitAddress = 0x000000007E300000ULL;

    cpu::Memory64 memory(0x8000U);
    ok &= expect(memory.map(codeBase, 0x100U, {true, true, false}) &&
                 memory.map(apiThunk, 0x10U, {true, false, true}) &&
                 memory.map(tebBase, 0x1000U, {true, true, false}) &&
                 memory.map(stackBase, stackSize, {true, true, false}),
                 "maps process code, API thunk, TEB, and stack");

    const auto nextInstruction = codeBase + 8U;
    const auto displacement = static_cast<std::int32_t>(
        static_cast<std::int64_t>(apiThunk) -
        static_cast<std::int64_t>(nextInstruction));
    const auto raw = static_cast<std::uint32_t>(displacement);
    // Exercise SSE through the resumable process session before dispatching
    // the API call and returning from the guest entry point.
    const std::array<std::uint8_t, 9U> code{
        0x0FU, 0x57U, 0xC1U, // xorps xmm0, xmm1
        0xE8U,
        static_cast<std::uint8_t>(raw & 0xFFU),
        static_cast<std::uint8_t>((raw >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 24U) & 0xFFU),
        0xC3U
    };
    ok &= expect(memory.writeBytes(codeBase, code) &&
                 memory.protect(codeBase, 0x100U, {true, false, true}),
                 "installs a guest main that calls an API and returns");

    runtime::GuestProcessStartupResult64 startup{};
    startup.success = true;
    startup.initialState.rip = codeBase;
    startup.initialState.gsBase = tebBase;
    startup.initialState.xmmRegisters[1U].fill(0x0FU);
    std::array<std::uint8_t, 16U> expectedXmm{};
    expectedXmm.fill(0x0FU);
    startup.initialState.registers[
        cpu::registerIndex(cpu::Register64::rsp)] =
            stackBase + stackSize - 8U;
    ok &= expect(memory.write64(stackBase + stackSize - 8U, exitAddress),
                 "installs the process return sentinel");

    runtime::GuestApiDispatcher64 dispatcher;
    ok &= expect(dispatcher.registerHandler(
        apiThunk, [](cpu::CpuState64& state, cpu::Memory64&) {
            state.registers[cpu::registerIndex(cpu::Register64::rax)] = 42U;
            return true;
        }), "registers a process API handler");

    const std::array<runtime::GuestCodeRegion64, 1U> regions{{
        {codeBase, code.size()}
    }};
    const auto executed = runtime::executeGuestProcess64(
        memory, startup, regions, dispatcher, exitAddress, 100U);
    ok &= expect(executed.success && executed.exitCode == 42U &&
                 executed.execution.state.rip == exitAddress &&
                 executed.execution.state.gsBase == tebBase &&
                 executed.execution.state.xmmRegisters[0U] == expectedXmm,
                 "dispatches guest API calls, completes at the exit sentinel, and preserves the primary TEB GS base");


    // A resumable session must preserve the post-quantum RIP and registers.
    runtime::GuestProcessExecutionSession64 session(startup);
    ok &= expect(session.valid(), "creates a resumable primary execution session");
    const auto firstQuantum = session.runQuantum(
        memory, regions, dispatcher, exitAddress, 1U);
    ok &= expect(firstQuantum.state ==
                     runtime::GuestProcessExecutionState64::yielded &&
                 firstQuantum.execution.reason == cpu::StopReason64::instructionLimit &&
                 firstQuantum.execution.state.xmmRegisters[0U] == expectedXmm &&
                 session.cpuState().xmmRegisters[0U] == expectedXmm &&
                 session.instructionsExecuted() == 1U,
                 "executes SSE and preserves XMM state across the first quantum");
    const auto secondQuantum = session.runQuantum(
        memory, regions, dispatcher, exitAddress, 1U);
    ok &= expect(secondQuantum.state ==
                     runtime::GuestProcessExecutionState64::yielded &&
                 secondQuantum.execution.reason == cpu::StopReason64::instructionLimit &&
                 session.cpuState().xmmRegisters[0U] == expectedXmm &&
                 session.instructionsExecuted() == 2U,
                 "preserves XMM state while dispatching the following guest API call");
    const auto thirdQuantum = session.runQuantum(
        memory, regions, dispatcher, exitAddress, 1U);
    ok &= expect(thirdQuantum.state ==
                     runtime::GuestProcessExecutionState64::completed &&
                 thirdQuantum.exitCode == 42U &&
                 session.cpuState().gsBase == tebBase &&
                 session.cpuState().xmmRegisters[0U] == expectedXmm &&
                 session.instructionsExecuted() == 3U,
                 "resumes after API dispatch and completes with XMM state intact");


    // End-to-end primary WaitForSingleObject coordination. The primary must
    // stay parked across multiple worker quanta and resume only after exit.
    {
        cpu::Memory64 coordinatedMemory(0x20000U);
        constexpr std::uint64_t coordinatedCode = 0x0000000186000000ULL;
        constexpr std::uint64_t coordinatedWaitThunk = coordinatedCode + 0x100U;
        constexpr std::uint64_t coordinatedExit = 0x000000007E400000ULL;
        constexpr std::uint64_t coordinatedTeb = 0x000000007C400000ULL;
        constexpr std::uint64_t coordinatedStack = 0x000000007D400000ULL;
        constexpr std::uint64_t coordinatedStackSize = 0x2000U;
        std::array<std::uint8_t, 0x40U> coordinatedBytes{};
        const auto waitNext = coordinatedCode + 5U;
        const auto waitDisp = static_cast<std::int32_t>(
            static_cast<std::int64_t>(coordinatedWaitThunk) -
            static_cast<std::int64_t>(waitNext));
        const auto waitRaw = static_cast<std::uint32_t>(waitDisp);
        coordinatedBytes[0] = 0xE8U;
        for (unsigned i = 0U; i < 4U; ++i)
            coordinatedBytes[1U + i] =
                static_cast<std::uint8_t>(waitRaw >> (i * 8U));
        coordinatedBytes[5] = 0xB8U;
        coordinatedBytes[6] = 42U;
        coordinatedBytes[10] = 0xC3U;
        coordinatedBytes[0x20] = 0x90U;
        coordinatedBytes[0x21] = 0x90U;
        coordinatedBytes[0x22] = 0x90U;
        coordinatedBytes[0x23] = 0xB8U;
        coordinatedBytes[0x24] = 7U;
        coordinatedBytes[0x28] = 0xC3U;
        ok &= expect(coordinatedMemory.map(coordinatedCode, coordinatedBytes.size(),
                                           {true, true, false}) &&
                         coordinatedMemory.writeBytes(coordinatedCode, coordinatedBytes) &&
                         coordinatedMemory.protect(coordinatedCode, coordinatedBytes.size(),
                                                   {true, false, true}) &&
                         coordinatedMemory.map(coordinatedWaitThunk, 0x10U,
                                               {true, false, true}) &&
                         coordinatedMemory.map(coordinatedTeb, 0x1000U,
                                               {true, true, false}) &&
                         coordinatedMemory.map(coordinatedStack, coordinatedStackSize,
                                               {true, true, false}),
                     "maps primary/worker coordinator guest state");
        ok &= expect(coordinatedMemory.write64(
                         coordinatedStack + coordinatedStackSize - 8U, coordinatedExit),
                     "installs primary coordinator exit sentinel");
        const runtime::GuestCodeRegion64 coordinatedRegion{
            coordinatedCode, coordinatedBytes.size()};
        runtime::GuestApiDispatcher64 coordinatedDispatcher;
        runtime::GuestThreadScheduler64* coordinatedScheduler = nullptr;
        std::uint32_t coordinatedTarget = 0U, coordinatedError = 0U;
        runtime::GuestThreadScheduler64 workerScheduler(
            coordinatedMemory, coordinatedDispatcher,
            std::span<const runtime::GuestCodeRegion64>(&coordinatedRegion, 1U),
            coordinatedExit, 1U, 0x4000U, 0x70030000ULL);
        coordinatedScheduler = &workerScheduler;
        ok &= expect(workerScheduler.createThread(
                         coordinatedCode + 0x20U, 0U,
                         coordinatedTarget, coordinatedError),
                     "creates a worker target for the primary wait");
        ok &= expect(coordinatedDispatcher.registerYieldHandler(
                         coordinatedWaitThunk,
                         [&](cpu::CpuState64& state, cpu::Memory64&, bool& shouldYield) {
                             const auto waitResult =
                                 coordinatedScheduler->blockPrimaryThreadOn(
                                     coordinatedTarget);
                             shouldYield = waitResult ==
                                 runtime::GuestThreadWaitResult64::blocked;
                             state.registers[cpu::registerIndex(cpu::Register64::rax)] =
                                 shouldYield ? 0xFFFFFFFFU : 0U;
                             return waitResult !=
                                 runtime::GuestThreadWaitResult64::invalidHandle &&
                                 waitResult != runtime::GuestThreadWaitResult64::selfWait;
                         }),
                     "registers primary wait yield handler");
        runtime::GuestProcessStartupResult64 coordinatedStartup{};
        coordinatedStartup.success = true;
        coordinatedStartup.initialState.rip = coordinatedCode;
        coordinatedStartup.initialState.gsBase = coordinatedTeb;
        coordinatedStartup.initialState.registers[
            cpu::registerIndex(cpu::Register64::rsp)] =
                coordinatedStack + coordinatedStackSize - 8U;
        runtime::GuestProcessExecutionSession64 coordinatedSession(coordinatedStartup);
        runtime::GuestProcessThreadCoordinator64 coordinator(
            coordinatedSession, workerScheduler, coordinatedMemory,
            std::span<const runtime::GuestCodeRegion64>(&coordinatedRegion, 1U),
            coordinatedDispatcher, coordinatedExit);
        const auto primaryWaitStep = coordinator.runNextQuantum(16U);
        ok &= expect(primaryWaitStep.ranPrimary &&
                         primaryWaitStep.primary.state ==
                             runtime::GuestProcessExecutionState64::yielded &&
                         primaryWaitStep.primaryBlocked,
                     "parks primary after its infinite wait API yields");
        const auto workerStep = coordinator.runNextQuantum(1U);
        ok &= expect(workerStep.ranWorker && !workerStep.ranPrimary &&
                         workerStep.primaryBlocked,
                     "does not resume primary while its worker target is active");
        runtime::GuestProcessCoordinatorStep64 resumedStep{};
        for (unsigned i = 0U; i < 12U &&
             resumedStep.primary.state != runtime::GuestProcessExecutionState64::completed;
             ++i)
            resumedStep = coordinator.runNextQuantum(1U);
        ok &= expect(resumedStep.ranPrimary &&
                         resumedStep.primary.state ==
                             runtime::GuestProcessExecutionState64::completed &&
                         resumedStep.primary.exitCode == 42U &&
                         !resumedStep.primaryBlocked,
                     "resumes primary after worker exit and completes guest code");
    }


    // A finite primary wait must resume through the coordinator with
    // WAIT_TIMEOUT, not be mistaken for successful object completion.
    {
        cpu::Memory64 timeoutMemory(0x20000U);
        constexpr std::uint64_t timeoutCode = 0x0000000186500000ULL;
        constexpr std::uint64_t timeoutThunk = timeoutCode + 0x100U;
        constexpr std::uint64_t timeoutExit = 0x000000007E450000ULL;
        constexpr std::uint64_t timeoutTeb = 0x000000007C450000ULL;
        constexpr std::uint64_t timeoutStack = 0x000000007D450000ULL;
        constexpr std::uint64_t timeoutStackSize = 0x2000U;
        std::array<std::uint8_t, 0x40U> bytes{};
        const auto next = timeoutCode + 5U;
        const auto displacement = static_cast<std::int32_t>(
            static_cast<std::int64_t>(timeoutThunk) - static_cast<std::int64_t>(next));
        const auto raw = static_cast<std::uint32_t>(displacement);
        bytes[0] = 0xE8U;
        for (unsigned i = 0U; i < 4U; ++i)
            bytes[1U + i] = static_cast<std::uint8_t>(raw >> (i * 8U));
        bytes[5] = 0xC3U;
        bytes[0x20] = 0xC3U;
        ok &= expect(timeoutMemory.map(timeoutCode, bytes.size(), {true, true, false}) &&
                         timeoutMemory.writeBytes(timeoutCode, bytes) &&
                         timeoutMemory.protect(timeoutCode, bytes.size(), {true, false, true}) &&
                         timeoutMemory.map(timeoutThunk, 0x10U, {true, false, true}) &&
                         timeoutMemory.map(timeoutTeb, 0x1000U, {true, true, false}) &&
                         timeoutMemory.map(timeoutStack, timeoutStackSize, {true, true, false}) &&
                         timeoutMemory.write64(timeoutStack + timeoutStackSize - 8U, timeoutExit),
                     "maps primary finite-wait fixture");
        const runtime::GuestCodeRegion64 region{timeoutCode, bytes.size()};
        runtime::GuestApiDispatcher64 timeoutDispatcher;
        runtime::GuestThreadScheduler64* scheduler = nullptr;
        runtime::GuestThreadScheduler64 workers(
            timeoutMemory, timeoutDispatcher,
            std::span<const runtime::GuestCodeRegion64>(&region, 1U),
            timeoutExit, 1U, 0x4000U, 0x70035000ULL);
        scheduler = &workers;
        std::uint32_t target = 0U, peer = 0U, createError = 0U;
        ok &= expect(workers.createThread(timeoutCode + 0x20U, 0U, target, createError) &&
                         workers.createThread(timeoutCode + 0x20U, 0U, peer, createError),
                     "creates a mutually blocked worker pair for primary finite wait");
        ok &= expect(workers.blockThreadOn(target, peer) ==
                         runtime::GuestThreadWaitResult64::blocked &&
                         workers.blockThreadOn(peer, target) ==
                         runtime::GuestThreadWaitResult64::blocked,
                     "blocks both workers so only virtual timeout can release primary");
        ok &= expect(timeoutDispatcher.registerYieldHandler(
                         timeoutThunk,
                         [&](cpu::CpuState64& state, cpu::Memory64&, bool& shouldYield) {
                             const auto result = scheduler->waitPrimaryThreadOn(target, 3U);
                             shouldYield = result == runtime::GuestThreadWaitResult64::blocked;
                             state.registers[cpu::registerIndex(cpu::Register64::rax)] =
                                 shouldYield ? 0xFFFFFFFFU :
                                 result == runtime::GuestThreadWaitResult64::timedOut ? 258U : 0U;
                             return result != runtime::GuestThreadWaitResult64::invalidHandle &&
                                    result != runtime::GuestThreadWaitResult64::selfWait;
                         }),
                     "registers primary finite-wait handler");
        runtime::GuestProcessStartupResult64 timeoutStartup{};
        timeoutStartup.success = true;
        timeoutStartup.initialState.rip = timeoutCode;
        timeoutStartup.initialState.gsBase = timeoutTeb;
        timeoutStartup.initialState.registers[
            cpu::registerIndex(cpu::Register64::rsp)] =
                timeoutStack + timeoutStackSize - 8U;
        runtime::GuestProcessExecutionSession64 primary(timeoutStartup);
        runtime::GuestProcessThreadCoordinator64 coordinator(
            primary, workers, timeoutMemory,
            std::span<const runtime::GuestCodeRegion64>(&region, 1U),
            timeoutDispatcher, timeoutExit);
        const auto parked = coordinator.runNextQuantum(8U);
        ok &= expect(parked.ranPrimary && parked.primaryBlocked,
                     "parks primary while finite wait is pending");
        const auto idle = coordinator.runNextQuantum(1U);
        ok &= expect(idle.primaryBlocked && idle.waitingForVirtualTime &&
                         !idle.deadlocked && idle.nextWaitDeadlineMilliseconds == 3U,
                     "reports a pending virtual deadline instead of a false deadlock");
        ok &= expect(coordinator.advanceVirtualTime(2U) && workers.primaryThreadBlocked(),
                     "keeps primary parked before finite deadline");
        ok &= expect(coordinator.virtualTimeMilliseconds() == 2U,
                     "exposes host-driven virtual clock through process coordinator");
        const auto beforeDeadline = coordinator.runNextQuantum(1U);
        ok &= expect(beforeDeadline.waitingForVirtualTime &&
                         beforeDeadline.nextWaitDeadlineMilliseconds == 3U,
                     "continues waiting for virtual time before the deadline");
        ok &= expect(coordinator.advanceVirtualTime(1U) && !workers.primaryThreadBlocked(),
                     "expires primary wait at virtual deadline");
        const auto resumed = coordinator.runNextQuantum(8U);
        ok &= expect(resumed.ranPrimary &&
                         resumed.primary.state == runtime::GuestProcessExecutionState64::completed &&
                         resumed.primary.exitCode == 258U &&
                         !resumed.primaryBlocked,
                     "resumes primary with WAIT_TIMEOUT through coordinator");
        std::string shutdownError;
        ok &= expect(workers.shutdown(shutdownError),
                     "shuts down primary finite-wait fixture");
    }

    // If all workers are blocked in a dependency cycle while primary waits,
    // the coordinator must report deadlock instead of silently spinning.
    {
        // Isolate this fixture from the process execution test's mappings and
        // finite guest-memory budget so stack allocation is deterministic.
        cpu::Memory64 deadlockMemory(0x10000U);
        constexpr std::uint64_t deadlockCode = 0x0000000187000000ULL;
        constexpr std::uint64_t deadlockExit = 0x000000007E500000ULL;
        constexpr std::array<std::uint8_t, 1U> deadlockReturn{0xC3U};
        ok &= expect(deadlockMemory.map(deadlockCode, 0x1000U, {true, true, false}) &&
                         deadlockMemory.writeBytes(deadlockCode, deadlockReturn) &&
                         deadlockMemory.protect(deadlockCode, 0x1000U, {true, false, true}),
                     "maps isolated code for coordinator deadlock detection");
        const std::array<runtime::GuestCodeRegion64, 1U> deadlockRegions{{
            {deadlockCode, deadlockReturn.size()}
        }};
        runtime::GuestApiDispatcher64 deadlockDispatcher;
        runtime::GuestThreadScheduler64 deadlockScheduler(
            deadlockMemory, deadlockDispatcher, deadlockRegions, deadlockExit,
            1U, 0x1000U, 0x70050000ULL);
        std::uint32_t firstBlocked = 0U, secondBlocked = 0U;
        std::uint32_t createError = 0U;
        const bool firstCreated = deadlockScheduler.createThread(
            deadlockCode, 0U, firstBlocked, createError);
        const bool secondCreated = firstCreated && deadlockScheduler.createThread(
            deadlockCode, 0U, secondBlocked, createError);
        ok &= expect(firstCreated && secondCreated,
                     "creates workers for coordinator deadlock detection");
        ok &= expect(deadlockScheduler.blockThreadOn(firstBlocked, secondBlocked) ==
                         runtime::GuestThreadWaitResult64::blocked &&
                         deadlockScheduler.blockThreadOn(secondBlocked, firstBlocked) ==
                         runtime::GuestThreadWaitResult64::blocked &&
                         deadlockScheduler.blockPrimaryThreadOn(firstBlocked) ==
                         runtime::GuestThreadWaitResult64::blocked,
                     "creates primary and worker wait cycle with no runnable worker");
        runtime::GuestProcessExecutionSession64 blockedPrimarySession(startup);
        runtime::GuestProcessThreadCoordinator64 blockedCoordinator(
            blockedPrimarySession, deadlockScheduler, deadlockMemory, deadlockRegions,
            deadlockDispatcher, deadlockExit);
        const auto deadlockStep = blockedCoordinator.runNextQuantum(1U);
        ok &= expect(deadlockStep.primaryBlocked && deadlockStep.deadlocked &&
                         !deadlockStep.ranWorker && !deadlockStep.ranPrimary &&
                         !deadlockStep.error.empty(),
                     "reports deadlock when primary waits and no worker can run");
        std::string shutdownError;
        ok &= expect(deadlockScheduler.shutdown(shutdownError),
                     "shuts down scheduler after coordinator deadlock");
    }

    // Process shutdown while primary is parked must terminate scheduler
    // workers, clear the wait dependency, and make future quanta inert.
    {
        runtime::GuestThreadScheduler64 shutdownScheduler(
            memory, dispatcher, regions, exitAddress, 1U, 0x4000U,
            0x70070000ULL);
        std::uint32_t target = 0U, createError = 0U;
        ok &= expect(shutdownScheduler.createThread(
                         codeBase, 0U, target, createError) &&
                         shutdownScheduler.blockPrimaryThreadOn(target) ==
                             runtime::GuestThreadWaitResult64::blocked,
                     "parks primary on a live worker before coordinator shutdown");
        runtime::GuestProcessExecutionSession64 shutdownPrimary(startup);
        runtime::GuestProcessThreadCoordinator64 shutdownCoordinator(
            shutdownPrimary, shutdownScheduler, memory, regions,
            dispatcher, exitAddress);
        std::string shutdownError;
        ok &= expect(shutdownCoordinator.shutdown(shutdownError) &&
                         !shutdownScheduler.primaryThreadBlocked(),
                     "coordinator shutdown cancels primary wait and shuts workers down");
        const auto afterShutdown = shutdownCoordinator.runNextQuantum(1U);
        ok &= expect(!afterShutdown.ranPrimary && !afterShutdown.ranWorker &&
                         afterShutdown.primary.state ==
                             runtime::GuestProcessExecutionState64::failed,
                     "coordinator refuses to resume guest execution after shutdown");
    }

    const auto invalid = runtime::executeGuestProcess64(
        memory, runtime::GuestProcessStartupResult64{}, regions,
        dispatcher, exitAddress, 100U);
    ok &= expect(!invalid.success &&
                 invalid.execution.reason == cpu::StopReason64::invalidState,
                 "rejects an incomplete startup state");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
