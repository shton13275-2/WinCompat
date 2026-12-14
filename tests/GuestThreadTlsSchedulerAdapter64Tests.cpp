#include "wincompat/runtime/GuestThreadTlsSchedulerAdapter64.hpp"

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
    constexpr std::uint64_t codeBase = 0x140000000ULL;
    const std::vector<std::uint8_t> code{0xC3U};
    ok &= expect(memory.map(codeBase, code.size(), {true, true, false}) &&
                     memory.writeBytes(codeBase, code) &&
                     memory.protect(codeBase, code.size(), {true, false, true}),
                 "maps executable worker code");

    const runtime::GuestCodeRegion64 region{codeBase, code.size()};
    runtime::GuestApiDispatcher64 dispatcher;
    runtime::GuestThreadScheduler64 scheduler(
        memory, dispatcher,
        std::span<const runtime::GuestCodeRegion64>(&region, 1U),
        0x71000000ULL, 11U, 0x4000U, 0x70000000ULL);

    runtime::GuestLoadedModuleInfo64 executable{};
    executable.baseName = "fixture.exe";
    executable.imageBase = 0x140000000ULL;
    executable.entryPoint = codeBase;
    executable.imageSize = 0x1000U;
    std::vector<runtime::GuestTlsModuleLayout64> layouts{
        {"fixture.exe", executable.imageBase, false, {}}};

    runtime::GuestThreadTlsSchedulerAdapter64 adapter(
        memory, layouts, {}, executable, {region}, dispatcher,
        0x71000000ULL, 11U, 0x72000000ULL,
        0x75000000ULL, 0x76000000ULL,
        0x60000000ULL, 0x70000000ULL);
    adapter.bind(scheduler);

    std::uint32_t handle = 0U;
    std::uint32_t error = 0U;
    ok &= expect(scheduler.createThread(codeBase, 0U, handle, error),
                 "creates a worker and runs its TEB/TLS attach hook");
    const auto teb = adapter.tebForThread(handle);
    std::uint64_t stackBase = 0U, stackLimit = 0U, self = 0U;
    std::uint64_t processId = 0U, threadId = 0U, tlsVector = 1U, peb = 0U;
    ok &= expect(teb != 0U && adapter.attachedThreadCount() == 1U &&
                     memory.read64(teb + 0x08U, stackBase) && stackBase == 0x70004000ULL &&
                     memory.read64(teb + 0x10U, stackLimit) && stackLimit == 0x70000000ULL &&
                     memory.read64(teb + 0x30U, self) && self == teb &&
                     memory.read64(teb + 0x40U, processId) && processId == 11U &&
                     memory.read64(teb + 0x48U, threadId) && threadId == handle &&
                     memory.read64(teb + 0x58U, tlsVector) && tlsVector == 0U &&
                     memory.read64(teb + 0x60U, peb) && peb == 0x72000000ULL,
                 "initializes TEB stack bounds, self, ClientId, PEB, and TLS pointer");
    const auto step = scheduler.runNextQuantum(16U);
    ok &= expect(step.ranThread && step.threadId == handle &&
                     step.state == runtime::GuestThreadState64::terminated,
                 "runs worker to completion and invokes TLS detach hook");
    ok &= expect(adapter.attachedThreadCount() == 0U &&
                     adapter.tebForThread(handle) == 0U &&
                     !memory.canRead(teb, 1U),
                 "releases per-thread TEB after detach");
    std::uint32_t pendingHandle = 0U;
    ok &= expect(scheduler.createThread(codeBase, 0U, pendingHandle, error),
                 "creates a worker that remains live during scheduler shutdown");
    const auto pendingTeb = adapter.tebForThread(pendingHandle);
    ok &= expect(pendingTeb != 0U && adapter.attachedThreadCount() == 1U,
                 "attaches TEB/TLS for the pending worker");
    std::string shutdownError;
    ok &= expect(scheduler.shutdown(shutdownError) &&
                     adapter.attachedThreadCount() == 0U &&
                     !memory.canRead(pendingTeb, 1U),
                 "scheduler shutdown detaches live workers before releasing stacks");
    ok &= expect(!scheduler.createThread(codeBase, 0U, pendingHandle, error),
                 "rejects worker creation after scheduler shutdown");
    ok &= expect(adapter.shutdown(shutdownError),
                 "adapter shutdown succeeds after scheduler lifecycle cleanup");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
