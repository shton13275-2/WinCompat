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
    scheduler.setCurrentThreadChangedCallback([&](std::uint32_t id) { switches.push_back(id); });
    std::uint32_t first = 0U, second = 0U, error = 0U;
    ok &= expect(scheduler.createThread(0x140000000ULL, 0xABCULL, first, error),
                 "creates first x64 worker");
    ok &= expect(scheduler.createThread(0x140000008ULL, 0xDEFULL, second, error),
                 "creates second x64 worker");
    ok &= expect(first != second && scheduler.threadCount() == 2U,
                 "assigns independent worker IDs");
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
    const auto mappedBeforeClose = memory.mappedBytes();
    ok &= expect(scheduler.closeThread(first, error), "closes completed worker handle");
    ok &= expect(memory.mappedBytes() < mappedBeforeClose,
                 "releases completed worker stack after handle close");
    ok &= expect(!scheduler.closeThread(first, error) &&
                     error == runtime::kGuestThreadErrorInvalidHandle64,
                 "rejects duplicate handle close");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
