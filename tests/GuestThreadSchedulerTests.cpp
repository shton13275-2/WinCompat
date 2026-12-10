#include "wincompat/runtime/GuestThreadScheduler.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {

using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::runtime::GuestApiDispatcher;
using wincompat::runtime::GuestCodeRegion32;
using wincompat::runtime::GuestThreadInfo32;
using wincompat::runtime::GuestThreadScheduler32;
using wincompat::runtime::GuestThreadState32;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

bool installCode(Memory32& memory,
                 std::uint32_t base,
                 const std::vector<std::uint8_t>& code) {
    if (!memory.map(base, static_cast<std::uint32_t>(code.size()),
                    MemoryPermissions{true, true, false})) {
        return false;
    }
    if (!memory.writeBytes(base, code)) {
        return false;
    }
    return memory.protect(base, static_cast<std::uint32_t>(code.size()),
                          MemoryPermissions{true, false, true});
}

} // namespace

int main() {
    bool ok = true;
    Memory32 memory(1024U * 1024U);
    const std::vector<std::uint8_t> code{
        0xB8U, 0x11U, 0x00U, 0x00U, 0x00U, // mov eax,17
        0xC2U, 0x04U, 0x00U,               // ret 4
        0x90U, 0x90U,                      // padding
        0xB8U, 0x22U, 0x00U, 0x00U, 0x00U, // mov eax,34
        0xC2U, 0x04U, 0x00U                // ret 4
    };
    ok &= expect(installCode(memory, 0x4000U, code),
                 "maps executable code for guest thread start routines");

    const GuestCodeRegion32 codeRegion{
        0x4000U, static_cast<std::uint32_t>(code.size())};
    GuestApiDispatcher dispatcher;
    GuestThreadScheduler32 scheduler(
        memory, dispatcher, std::span<const GuestCodeRegion32>(&codeRegion, 1U),
        77U, 0x4000U, 0x70000000U);
    ok &= expect(scheduler.valid(),
                 "constructs a scheduler from validated executable regions");
    ok &= expect(scheduler.primaryThreadId() == 77U &&
                     scheduler.currentThreadId() == 77U,
                 "preserves the configured primary guest thread ID");

    std::vector<std::uint32_t> observedThreadIds;
    scheduler.setCurrentThreadChangedCallback(
        [&observedThreadIds](std::uint32_t id) {
            observedThreadIds.push_back(id);
        });

    std::uint32_t firstHandle = 0U, secondHandle = 0U, error = 0U;
    ok &= expect(scheduler.createThread(
                     0x4000U, 0xAAAAU, firstHandle, error),
                 "creates the first guest thread with its own stack");
    ok &= expect(scheduler.createThread(
                     0x400AU, 0xBBBBU, secondHandle, error),
                 "creates the second guest thread with its own stack");
    ok &= expect(firstHandle != 0U && secondHandle != 0U &&
                     firstHandle != secondHandle &&
                     scheduler.threadCount() == 2U,
                 "assigns unique handles and tracks both guest threads");

    auto step = scheduler.runNextQuantum(1U);
    ok &= expect(step.ranThread && step.threadId == firstHandle &&
                     step.state == GuestThreadState32::ready &&
                     step.instructionsExecuted == 1U,
                 "runs one instruction from the first thread");
    step = scheduler.runNextQuantum(1U);
    ok &= expect(step.ranThread && step.threadId == secondHandle &&
                     step.state == GuestThreadState32::ready &&
                     step.instructionsExecuted == 1U,
                 "round-robins the next quantum to the second thread");

    bool signaled = false;
    ok &= expect(scheduler.waitForThread(
                     firstHandle, wincompat::runtime::kGuestInfiniteWait,
                     100U, signaled, error) && signaled,
                 "waits until the first thread returns from its start routine");

    GuestThreadInfo32 firstInfo{};
    ok &= expect(scheduler.getThreadInfo(firstHandle, firstInfo, error) &&
                     firstInfo.state == GuestThreadState32::terminated &&
                     firstInfo.exitCode == 17U,
                 "captures the first thread's EAX value as its exit code");

    ok &= expect(scheduler.waitForThread(
                     secondHandle, wincompat::runtime::kGuestInfiniteWait,
                     100U, signaled, error) && signaled,
                 "waits for the second guest thread");
    GuestThreadInfo32 secondInfo{};
    ok &= expect(scheduler.getThreadInfo(secondHandle, secondInfo, error) &&
                     secondInfo.state == GuestThreadState32::terminated &&
                     secondInfo.exitCode == 34U,
                 "keeps CPU state and exit codes separate for each thread");
    ok &= expect(scheduler.currentThreadId() == 77U,
                 "restores the primary thread ID after scheduled execution");
    ok &= expect(observedThreadIds.size() >= 7U &&
                     observedThreadIds.front() == 77U,
                 "notifies the host when the active guest thread changes");

    const auto mappedBeforeClose = memory.mappedBytes();
    ok &= expect(scheduler.closeThread(firstHandle, error) &&
                     scheduler.threadCount() == 1U,
                 "closes a completed thread handle");
    ok &= expect(memory.mappedBytes() < mappedBeforeClose,
                 "releases a closed thread's private guest stack");
    ok &= expect(!scheduler.closeThread(firstHandle, error) &&
                     error == wincompat::runtime::kGuestErrorInvalidHandle,
                 "rejects a duplicate close of the same thread handle");

    std::uint32_t invalidHandle = 0U;
    ok &= expect(!scheduler.createThread(
                     0x9000U, 0U, invalidHandle, error) &&
                     error == wincompat::runtime::kGuestErrorInvalidParameter,
                 "rejects thread entry points outside executable guest code");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
