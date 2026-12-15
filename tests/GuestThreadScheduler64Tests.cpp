#include "wincompat/runtime/GuestThreadScheduler64.hpp"

#include <array>
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <utility>
#include <vector>

namespace {
bool expect(bool value, const char* message) {
    if (!value) std::cerr << "FAILED: " << message << '\n';
    return value;
}
}
int main() {
    using namespace wincompat;
    bool ok = true;
    cpu::Memory64 memory(1024U * 1024U);
    const std::vector<std::uint8_t> code{
        0xB8U, 0x11U, 0x00U, 0x00U, 0x00U, // mov eax,17
        0xC3U,                               // ret
        0x90U, 0x90U,
        0xB8U, 0x22U, 0x00U, 0x00U, 0x00U, // mov eax,34
        0xC3U
    };
    ok &= expect(memory.map(0x140000000ULL, code.size(), {true, true, false}),
                 "maps x64 worker code");
    ok &= expect(memory.writeBytes(0x140000000ULL, code), "writes x64 worker code");
    ok &= expect(memory.protect(0x140000000ULL, code.size(), {true, false, true}),
                 "marks x64 worker code executable");
    const runtime::GuestCodeRegion64 region{0x140000000ULL, code.size()};
    runtime::GuestApiDispatcher64 dispatcher;
    runtime::GuestThreadScheduler64 scheduler(
        memory, dispatcher, std::span<const runtime::GuestCodeRegion64>(&region, 1U),
        0x71000000ULL, 77U, 0x4000U, 0x70000000ULL);
    ok &= expect(scheduler.valid(), "constructs x64 scheduler");

    // Executable ranges use half-open intervals: adjacency is valid, while
    // exact duplicates and partial intersections must be rejected.
    {
        const std::array<runtime::GuestCodeRegion64, 2U> adjacent{{
            {region.base, 7U}, {region.base + 7U, region.size - 7U}
        }};
        runtime::GuestThreadScheduler64 adjacentScheduler(
            memory, dispatcher, adjacent, 0x71000001ULL, 78U,
            0x4000U, 0x70010000ULL);
        ok &= expect(adjacentScheduler.valid(),
                     "accepts adjacent executable regions with no shared bytes");
    }
    {
        const std::array<runtime::GuestCodeRegion64, 2U> duplicate{{
            region, region
        }};
        runtime::GuestThreadScheduler64 duplicateScheduler(
            memory, dispatcher, duplicate, 0x71000002ULL, 79U,
            0x4000U, 0x70020000ULL);
        ok &= expect(!duplicateScheduler.valid() &&
                         duplicateScheduler.initializationError().find("overlap") !=
                             std::string::npos,
                     "rejects an exact duplicate executable region");
    }
    {
        const std::array<runtime::GuestCodeRegion64, 2U> partialOverlap{{
            {region.base, 9U}, {region.base + 7U, region.size - 7U}
        }};
        runtime::GuestThreadScheduler64 overlapScheduler(
            memory, dispatcher, partialOverlap, 0x71000003ULL, 80U,
            0x4000U, 0x70030000ULL);
        ok &= expect(!overlapScheduler.valid() &&
                         overlapScheduler.initializationError().find("overlap") !=
                             std::string::npos,
                     "rejects partially overlapping executable regions");
    }
    {
        const runtime::GuestCodeRegion64 overflowing{
            std::numeric_limits<std::uint64_t>::max() - 1U, 4U
        };
        runtime::GuestThreadScheduler64 overflowScheduler(
            memory, dispatcher,
            std::span<const runtime::GuestCodeRegion64>(&overflowing, 1U),
            0x71000004ULL, 81U, 0x4000U, 0x70040000ULL);
        ok &= expect(!overflowScheduler.valid() &&
                         overflowScheduler.initializationError().find("not executable") !=
                             std::string::npos,
                     "rejects executable regions whose end address overflows");
    }
    std::vector<std::uint32_t> switches;
    std::vector<std::uint32_t> attached;
    std::vector<std::uint32_t> detached;
    std::vector<std::pair<std::uint32_t, std::uint64_t>> threadContexts;
    scheduler.setCurrentThreadChangedCallback([&](std::uint32_t id) { switches.push_back(id); });
    scheduler.setCurrentThreadContextChangedCallback(
        [&](std::uint32_t id, std::uint64_t gsBase) {
            threadContexts.emplace_back(id, gsBase);
        });
    scheduler.setThreadCreatedCallback(
        [&](std::uint32_t id, std::uint64_t, std::uint64_t,
            cpu::CpuState64& state, std::uint32_t& callbackError) {
            callbackError = 0U;
            state.gsBase = 0x72000000ULL + static_cast<std::uint64_t>(id) * 0x1000ULL;
            attached.push_back(id);
            return true;
        });
    scheduler.setThreadTerminatedCallback(
        [&](std::uint32_t id, cpu::CpuState64& state, std::string& callbackError) {
            callbackError.clear();
            const bool validGsBase = state.gsBase ==
                0x72000000ULL + static_cast<std::uint64_t>(id) * 0x1000ULL;
            if (validGsBase) detached.push_back(id);
            return validGsBase;
        });
    std::uint32_t first = 0U, second = 0U, error = 0U;
    ok &= expect(scheduler.createThread(0x140000000ULL, 0xABCULL, first, error),
                 "creates first x64 worker");
    ok &= expect(scheduler.createThread(0x140000008ULL, 0xDEFULL, second, error),
                 "creates second x64 worker");
    ok &= expect(first != second && scheduler.threadCount() == 2U &&
                     attached.size() == 2U,
                 "assigns independent worker IDs and attaches each worker before scheduling");
    auto step = scheduler.runNextQuantum(1U);
    ok &= expect(step.ranThread && step.threadId == first &&
                     step.state == runtime::GuestThreadState64::ready,
                 "runs one bounded instruction from first worker");
    step = scheduler.runNextQuantum(1U);
    ok &= expect(step.ranThread && step.threadId == second &&
                     step.state == runtime::GuestThreadState64::ready,
                 "round-robins to second worker");
    step = scheduler.runNextQuantum(16U);
    runtime::GuestThreadInfo64 info{};
    ok &= expect(step.ranThread && step.threadId == first &&
                     scheduler.getThreadInfo(first, info, error) &&
                     info.state == runtime::GuestThreadState64::terminated &&
                     info.exitCode == 17U,
                 "preserves first worker state and captures its exit code");
    step = scheduler.runNextQuantum(16U);
    ok &= expect(step.ranThread && step.threadId == second &&
                     scheduler.getThreadInfo(second, info, error) &&
                     info.state == runtime::GuestThreadState64::terminated &&
                     info.exitCode == 34U,
                 "preserves second worker state and captures its exit code");
    ok &= expect(scheduler.currentThreadId() == 77U && switches.size() >= 8U,
                 "restores primary thread after each worker quantum");
    ok &= expect(!threadContexts.empty() &&
                     threadContexts.front().first == first &&
                     threadContexts.front().second ==
                         0x72000000ULL + static_cast<std::uint64_t>(first) * 0x1000ULL &&
                     threadContexts.back().first == 77U &&
                     threadContexts.back().second == 0U,
                 "publishes each worker GS base and clears it when restoring the primary thread");
    ok &= expect(detached.size() == 2U && detached[0] == first &&
                     detached[1] == second,
                 "runs each thread detach hook once before stack release");
    const auto mappedBeforeClose = memory.mappedBytes();
    ok &= expect(scheduler.closeThread(first, error), "closes completed worker handle");
    ok &= expect(memory.mappedBytes() < mappedBeforeClose,
                 "releases completed worker stack after handle close");
    ok &= expect(!scheduler.closeThread(first, error) &&
                     error == runtime::kGuestThreadErrorInvalidHandle64,
                 "rejects duplicate handle close");
    std::uint32_t closedWhileRunning = 0U;
    ok &= expect(scheduler.createThread(0x140000000ULL, 0U,
                                        closedWhileRunning, error),
                 "creates a worker whose handle will be closed before exit");
    const auto mappedWithThird = memory.mappedBytes();
    ok &= expect(scheduler.closeThread(closedWhileRunning, error),
                 "closes a live worker handle without terminating the worker");
    step = scheduler.runNextQuantum(16U);
    ok &= expect(step.ranThread && step.threadId == closedWhileRunning &&
                     step.state == runtime::GuestThreadState64::terminated &&
                     memory.mappedBytes() < mappedWithThird,
                 "continues a closed-handle worker and releases its stack on exit");
    std::uint32_t waiter = 0U, target = 0U;
    ok &= expect(scheduler.createThread(0x140000000ULL, 0U, waiter, error) &&
                     scheduler.createThread(0x140000008ULL, 0U, target, error),
                 "creates waiter and target workers");
    ok &= expect(scheduler.blockThreadOn(waiter, target) ==
                     runtime::GuestThreadWaitResult64::blocked,
                 "blocks a waiter on a live target");
    runtime::GuestThreadInfo64 waitInfo{};
    ok &= expect(scheduler.getThreadInfo(waiter, waitInfo, error) &&
                     waitInfo.state == runtime::GuestThreadState64::blocked,
                 "exposes blocked state without executing the waiter");
    step = scheduler.runNextQuantum(16U);
    ok &= expect(step.ranThread && step.threadId == target &&
                     step.state == runtime::GuestThreadState64::terminated,
                 "scheduler skips blocked waiter and runs its target");
    ok &= expect(scheduler.getThreadInfo(waiter, waitInfo, error) &&
                     waitInfo.state == runtime::GuestThreadState64::ready,
                 "wakes waiter when target terminates");
    step = scheduler.runNextQuantum(16U);
    ok &= expect(step.ranThread && step.threadId == waiter &&
                     step.state == runtime::GuestThreadState64::terminated,
                 "resumes the waiter on a later scheduler quantum");
    ok &= expect(scheduler.blockThreadOn(waiter, target) ==
                     runtime::GuestThreadWaitResult64::alreadyCompleted,
                 "does not block when target has already completed");
    ok &= expect(scheduler.blockThreadOn(waiter, waiter) ==
                     runtime::GuestThreadWaitResult64::selfWait,
                 "rejects waiting on the current thread itself");

    // Primary wait state is separate from worker records. A coordinator can
    // park the resumable primary session while workers continue to run.
    {
        cpu::Memory64 primaryWaitMemory(0x10000U);
        constexpr std::uint64_t primaryWaitCode = 0x140002000ULL;
        constexpr std::array<std::uint8_t, 1U> targetReturn{0xC3U};
        ok &= expect(primaryWaitMemory.map(primaryWaitCode, targetReturn.size(),
                                           {true, true, false}) &&
                         primaryWaitMemory.writeBytes(primaryWaitCode, targetReturn) &&
                         primaryWaitMemory.protect(primaryWaitCode, targetReturn.size(),
                                                   {true, false, true}),
                     "installs target code for primary wait test");
        const runtime::GuestCodeRegion64 primaryWaitRegion{
            primaryWaitCode, targetReturn.size()};
        runtime::GuestApiDispatcher64 primaryWaitDispatcher;
        runtime::GuestThreadScheduler64 primaryWaitScheduler(
            primaryWaitMemory, primaryWaitDispatcher,
            std::span<const runtime::GuestCodeRegion64>(&primaryWaitRegion, 1U),
            0x71002000ULL, 91U, 0x4000U, 0x70020000ULL);
        std::uint32_t targetId = 0U, createError = 0U;
        ok &= expect(primaryWaitScheduler.createThread(
                         primaryWaitCode, 0U, targetId, createError),
                     "creates a worker target for primary wait");
        ok &= expect(primaryWaitScheduler.blockPrimaryThreadOn(targetId) ==
                         runtime::GuestThreadWaitResult64::blocked &&
                         primaryWaitScheduler.primaryThreadBlocked(),
                     "records primary wait without adding it as a worker");
        const auto targetStep = primaryWaitScheduler.runNextQuantum(8U);
        ok &= expect(targetStep.ranThread && targetStep.threadId == targetId &&
                         targetStep.state == runtime::GuestThreadState64::terminated &&
                         !primaryWaitScheduler.primaryThreadBlocked(),
                     "worker termination wakes the primary wait dependency");
        ok &= expect(primaryWaitScheduler.blockPrimaryThreadOn(targetId) ==
                         runtime::GuestThreadWaitResult64::alreadyCompleted,
                     "primary wait returns immediately for a completed target");
        ok &= expect(primaryWaitScheduler.consumePrimaryThreadWake(),
                     "reports a one-shot primary wake notification");
        ok &= expect(!primaryWaitScheduler.consumePrimaryThreadWake(),
                     "consumes the primary wake notification only once");
    }

    {
        cpu::Memory64 shutdownMemory(0x20000U);
        constexpr std::uint64_t shutdownCode = 0x140002000ULL;
        constexpr std::uint64_t shutdownExit = 0x71003000ULL;
        const std::array<std::uint8_t, 1U> retCode{0xC3U};
        ok &= expect(shutdownMemory.map(shutdownCode, 0x1000U, {true, true, false}) &&
                         shutdownMemory.writeBytes(shutdownCode, retCode) &&
                         shutdownMemory.protect(shutdownCode, 0x1000U, {true, false, true}),
                     "maps code for primary-wait shutdown test");
        const runtime::GuestCodeRegion64 shutdownRegion{shutdownCode, 0x1000U};
        runtime::GuestApiDispatcher64 shutdownDispatcher;
        runtime::GuestThreadScheduler64 shutdownScheduler(
            shutdownMemory, shutdownDispatcher,
            std::span<const runtime::GuestCodeRegion64>(&shutdownRegion, 1U),
            shutdownExit, 71U, 0x4000U, 0x70060000ULL);
        std::uint32_t target = 0U, createError = 0U;
        ok &= expect(shutdownScheduler.createThread(
                         shutdownCode, 0U, target, createError) &&
                         shutdownScheduler.blockPrimaryThreadOn(target) ==
                             runtime::GuestThreadWaitResult64::blocked,
                     "sets primary wait before scheduler shutdown");
        std::string shutdownError;
        ok &= expect(shutdownScheduler.shutdown(shutdownError) &&
                         !shutdownScheduler.primaryThreadBlocked() &&
                         !shutdownScheduler.consumePrimaryThreadWake(),
                     "shutdown clears primary wait without publishing a false wake");
        runtime::GuestThreadInfo64 info{};
        ok &= expect(shutdownScheduler.getThreadInfo(target, info, createError) &&
                         info.state == runtime::GuestThreadState64::failed,
                     "shutdown marks unfinished workers failed");
    }

    {
        cpu::Memory64 waitMemory(0x20000U);
        constexpr std::uint64_t waitCode = 0x140001000ULL;
        constexpr std::uint64_t waitThunk = waitCode + 0x100U;
        std::vector<std::uint8_t> waitBytes(0x30U, 0x90U);
        const std::array<std::uint8_t, 10U> waiterCode{
            0xE8U, 0xFBU, 0x00U, 0x00U, 0x00U, // call wait thunk
            0x48U, 0x83U, 0xC0U, 0x01U,       // add rax,1
            0xC3U
        };
        const std::array<std::uint8_t, 6U> targetCode{
            0xB8U, 0x02U, 0x00U, 0x00U, 0x00U, 0xC3U
        };
        std::copy(waiterCode.begin(), waiterCode.end(), waitBytes.begin());
        std::copy(targetCode.begin(), targetCode.end(), waitBytes.begin() + 0x20U);
        ok &= expect(waitMemory.map(waitCode, waitBytes.size(), {true, true, false}) &&
                         waitMemory.writeBytes(waitCode, waitBytes) &&
                         waitMemory.protect(waitCode, waitBytes.size(), {true, false, true}),
                     "installs guest waiter and target routines");
        ok &= expect(waitMemory.map(waitThunk, 0x10U, {true, false, true}),
                     "maps guest wait API thunk");
        const runtime::GuestCodeRegion64 waitRegion{waitCode, waitBytes.size()};
        runtime::GuestApiDispatcher64 waitDispatcher;
        runtime::GuestThreadScheduler64* waitScheduler = nullptr;
        std::uint32_t targetHandle = 0U;
        ok &= expect(waitDispatcher.registerYieldHandler(
                         waitThunk,
                         [&](cpu::CpuState64& state, cpu::Memory64&, bool& shouldYield) {
                             const auto result = waitScheduler->blockThreadOn(
                                 waitScheduler->currentThreadId(), targetHandle);
                             shouldYield = result == runtime::GuestThreadWaitResult64::blocked;
                             state.registers[cpu::registerIndex(cpu::Register64::rax)] =
                                 shouldYield ? 0xDEADU : 0U;
                             return result != runtime::GuestThreadWaitResult64::invalidHandle &&
                                    result != runtime::GuestThreadWaitResult64::selfWait;
                         }),
                     "registers scheduler-aware yielding wait handler");
        runtime::GuestThreadScheduler64 waitSchedulerInstance(
            waitMemory, waitDispatcher,
            std::span<const runtime::GuestCodeRegion64>(&waitRegion, 1U),
            0x71001000ULL, 88U, 0x4000U, 0x70010000ULL);
        waitScheduler = &waitSchedulerInstance;
        std::uint32_t waiterHandle = 0U, createError = 0U;
        ok &= expect(waitSchedulerInstance.createThread(waitCode, 0U, waiterHandle, createError) &&
                         waitSchedulerInstance.createThread(waitCode + 0x20U, 0U,
                                                            targetHandle, createError),
                     "creates guest waiter and target threads");
        auto waitStep = waitSchedulerInstance.runNextQuantum(16U);
        runtime::GuestThreadInfo64 waiterInfo{};
        ok &= expect(waitStep.ranThread && waitStep.threadId == waiterHandle &&
                         waitStep.state == runtime::GuestThreadState64::blocked &&
                         waitSchedulerInstance.getThreadInfo(waiterHandle, waiterInfo, createError) &&
                         waiterInfo.state == runtime::GuestThreadState64::blocked,
                     "parks the current guest worker at the API yield boundary");
        waitStep = waitSchedulerInstance.runNextQuantum(16U);
        ok &= expect(waitStep.ranThread && waitStep.threadId == targetHandle &&
                         waitStep.state == runtime::GuestThreadState64::terminated,
                     "runs the wait target while the caller is blocked");
        waitStep = waitSchedulerInstance.runNextQuantum(16U);
        ok &= expect(waitStep.ranThread && waitStep.threadId == waiterHandle &&
                         waitStep.state == runtime::GuestThreadState64::terminated,
                     "resumes guest caller after target termination");
        ok &= expect(waitSchedulerInstance.getThreadInfo(waiterHandle, waiterInfo, createError) &&
                         waiterInfo.exitCode == 1U,
                     "continues guest instructions after the wait API returns");
    }

    // Finite worker waits are driven only by explicit virtual-time advances.
    {
        cpu::Memory64 timeoutMemory(0x10000U);
        constexpr std::uint64_t timeoutCode = 0x140002000ULL;
        constexpr std::uint64_t timeoutExit = 0x71002000ULL;
        const std::array<std::uint8_t, 1U> returnCode{0xC3U};
        ok &= expect(timeoutMemory.map(timeoutCode, 0x1000U, {true, true, false}) &&
                         timeoutMemory.writeBytes(timeoutCode, returnCode) &&
                         timeoutMemory.protect(timeoutCode, 0x1000U, {true, false, true}),
                     "maps isolated code for finite worker wait");
        const runtime::GuestCodeRegion64 timeoutRegion{timeoutCode, returnCode.size()};
        runtime::GuestApiDispatcher64 timeoutDispatcher;
        runtime::GuestThreadScheduler64 timeoutScheduler(
            timeoutMemory, timeoutDispatcher,
            std::span<const runtime::GuestCodeRegion64>(&timeoutRegion, 1U),
            timeoutExit, 1U, 0x1000U, 0x70020000ULL);
        std::uint32_t waiter = 0U, target = 0U, createError = 0U;
        ok &= expect(timeoutScheduler.createThread(timeoutCode, 0U, waiter, createError) &&
                         timeoutScheduler.createThread(timeoutCode, 0U, target, createError),
                     "creates waiter and target for finite worker wait");
        ok &= expect(timeoutScheduler.waitThreadOn(waiter, target, 5U) ==
                         runtime::GuestThreadWaitResult64::blocked,
                     "blocks worker on a finite virtual-time deadline");
        runtime::GuestThreadInfo64 info{};
        ok &= expect(timeoutScheduler.advanceVirtualTime(4U) &&
                         timeoutScheduler.getThreadInfo(waiter, info, createError) &&
                         info.state == runtime::GuestThreadState64::blocked,
                     "keeps worker blocked before its deadline");
        ok &= expect(timeoutScheduler.advanceVirtualTime(1U) &&
                         timeoutScheduler.getThreadInfo(waiter, info, createError) &&
                         info.state == runtime::GuestThreadState64::ready,
                     "wakes worker at its virtual-time deadline");
        const auto timeoutStep = timeoutScheduler.runNextQuantum(8U);
        ok &= expect(timeoutStep.ranThread && timeoutStep.threadId == waiter &&
                         timeoutStep.state == runtime::GuestThreadState64::terminated &&
                         timeoutScheduler.getThreadInfo(waiter, info, createError) &&
                         info.exitCode == 258U,
                     "returns WAIT_TIMEOUT in the resumed worker context");
        ok &= expect(timeoutScheduler.advanceVirtualTime(
                         std::numeric_limits<std::uint64_t>::max()) &&
                         timeoutScheduler.virtualTimeMilliseconds() ==
                             std::numeric_limits<std::uint64_t>::max(),
                     "saturates the virtual clock without wrapping");
        std::uint32_t saturatedWaiter = 0U;
        ok &= expect(timeoutScheduler.createThread(
                         timeoutCode, 0U, saturatedWaiter, createError) &&
                         timeoutScheduler.waitThreadOn(saturatedWaiter, target, 1U) ==
                             runtime::GuestThreadWaitResult64::timedOut &&
                         timeoutScheduler.getThreadInfo(
                             saturatedWaiter, info, createError) &&
                         info.state == runtime::GuestThreadState64::ready,
                     "expires a finite wait immediately when the saturated clock cannot advance");

        std::string timeoutShutdownError;
        ok &= expect(timeoutScheduler.shutdown(timeoutShutdownError),
                     "shuts down finite-wait scheduler");
    }


    {
        cpu::Memory64 failureMemory(1024U * 1024U);
        const std::uint64_t failureCodeBase = 0x150000000ULL;
        const std::array<std::uint8_t, 2U> failureCode{0x90U, 0xC3U};
        ok &= expect(failureMemory.map(
                         failureCodeBase, failureCode.size(), {true, true, false}) &&
                         failureMemory.writeBytes(failureCodeBase, failureCode) &&
                         failureMemory.protect(
                             failureCodeBase, failureCode.size(), {true, false, true}),
                     "maps code for detach-failure shutdown coverage");
        const runtime::GuestCodeRegion64 failureRegion{
            failureCodeBase, failureCode.size()};
        std::uint64_t retainedStackBase = 0U;
        std::uint64_t retainedStackSize = 0U;
        {
            runtime::GuestThreadScheduler64 failureScheduler(
                failureMemory, dispatcher,
                std::span<const runtime::GuestCodeRegion64>(&failureRegion, 1U),
                0x73000000ULL, 88U, 0x4000U, 0x76000000ULL);
            failureScheduler.setThreadCreatedCallback(
                [&](std::uint32_t, std::uint64_t stackBase, std::uint64_t stackSize,
                    cpu::CpuState64&, std::uint32_t& callbackError) {
                    retainedStackBase = stackBase;
                    retainedStackSize = stackSize;
                    callbackError = 0U;
                    return true;
                });
            failureScheduler.setThreadTerminatedCallback(
                [](std::uint32_t, cpu::CpuState64&, std::string& callbackError) {
                    callbackError = "simulated TLS detach failure";
                    return false;
                });
            std::uint32_t handle = 0U;
            std::uint32_t createError = 0U;
            ok &= expect(failureScheduler.createThread(
                             failureCodeBase, 0U, handle, createError),
                         "creates worker for detach-failure shutdown test");
            std::string shutdownError;
            ok &= expect(!failureScheduler.shutdown(shutdownError) &&
                             shutdownError == "simulated TLS detach failure" &&
                             failureMemory.canRead(retainedStackBase, 1U),
                         "preserves worker stack when its TLS detach hook fails");
            std::string repeatedError;
            ok &= expect(!failureScheduler.shutdown(repeatedError) &&
                             failureMemory.canRead(retainedStackBase, 1U),
                         "does not release retained stack on repeated failed shutdown");
        }
        ok &= expect(retainedStackBase != 0U && retainedStackSize == 0x4000U &&
                         failureMemory.canRead(retainedStackBase, 1U),
                     "scheduler destruction preserves stacks after failed detach");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
