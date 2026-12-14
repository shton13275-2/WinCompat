#include "wincompat/runtime/GuestThreadScheduler64.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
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
    std::vector<std::uint32_t> switches;
    std::vector<std::uint32_t> attached;
    std::vector<std::uint32_t> detached;
    scheduler.setCurrentThreadChangedCallback([&](std::uint32_t id) { switches.push_back(id); });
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
                     step.state == runtime::runtime::GuestThreadState64::ready,
                 "runs one bounded instruction from first worker");
    step = scheduler.runNextQuantum(1U);
    ok &= expect(step.ranThread && step.threadId == second &&
                     step.state == runtime::runtime::GuestThreadState64::ready,
                 "round-robins to second worker");
    step = scheduler.runNextQuantum(16U);
    runtime::GuestThreadInfo64 info{};
    ok &= expect(step.ranThread && step.threadId == first &&
                     scheduler.getThreadInfo(first, info, error) &&
                     info.state == runtime::runtime::GuestThreadState64::terminated &&
                     info.exitCode == 17U,
                 "preserves first worker state and captures its exit code");
    step = scheduler.runNextQuantum(16U);
    ok &= expect(step.ranThread && step.threadId == second &&
                     scheduler.getThreadInfo(second, info, error) &&
                     info.state == runtime::runtime::GuestThreadState64::terminated &&
                     info.exitCode == 34U,
                 "preserves second worker state and captures its exit code");
    ok &= expect(scheduler.currentThreadId() == 77U && switches.size() >= 8U,
                 "restores primary thread after each worker quantum");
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
                     step.state == runtime::runtime::GuestThreadState64::terminated &&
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
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
