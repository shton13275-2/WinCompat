#include "wincompat/runtime/GuestThreadTlsSchedulerAdapter64.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <utility>
#include <vector>

namespace {
bool expect(bool value, const char* message) {
    if (!value) std::cerr << "FAILED: " << message << '\n';
    return value;
}
}


bool runTlsIsolationFixture(bool failDetach = false) {
    using namespace wincompat;
    bool ok = true;
    cpu::Memory64 memory(4U * 1024U * 1024U);
    constexpr std::uint64_t imageBase = 0x140100000ULL;
    constexpr std::uint64_t apiThunk = 0x141000000ULL;
    constexpr std::uint64_t exitAddress = 0x71000000ULL;
    constexpr std::uint64_t workerStart = imageBase + 0x400U;

    ok &= expect(memory.map(imageBase, 0x1000U, {true, true, true}) &&
                     memory.map(apiThunk, 0x10U, {true, true, true}),
                 "maps TLS-bearing DLL image and callback API thunk");

    const auto callbackAddress = imageBase + 0x200U;
    const auto displacement = static_cast<std::int32_t>(
        static_cast<std::int64_t>(apiThunk) -
        static_cast<std::int64_t>(callbackAddress + 5U));
    const auto raw = static_cast<std::uint32_t>(displacement);
    const std::vector<std::uint8_t> callbackCode{
        0xE8U,
        static_cast<std::uint8_t>(raw & 0xFFU),
        static_cast<std::uint8_t>((raw >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 24U) & 0xFFU),
        0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0xC3U};
    const std::vector<std::uint8_t> workerCode{0xEBU, 0xFEU};
    ok &= expect(memory.writeBytes(callbackAddress, callbackCode) &&
                     memory.writeBytes(workerStart, workerCode),
                 "writes a real TLS callback and persistent worker entry");

    pe::TlsDirectory64 tlsDirectory{};
    tlsDirectory.addressOfIndexRva = 0x100U;
    tlsDirectory.callbackRvas = {0x200U};

    runtime::GuestLoadedModuleInfo64 executable{};
    executable.baseName = "isolation.exe";
    executable.imageBase = 0x140000000ULL;
    executable.imageSize = 0x1000U;

    runtime::GuestLoadedModuleInfo64 dll{};
    dll.baseName = "threadtls.dll";
    dll.imageBase = imageBase;
    dll.imageSize = 0x1000U;
    dll.hasTlsDirectory = true;
    dll.tlsDirectory = tlsDirectory;

    const std::vector<runtime::GuestTlsModuleLayout64> layouts{
        {executable.baseName, executable.imageBase, false, {}},
        {dll.baseName, dll.imageBase, true, tlsDirectory}};
    const std::vector<runtime::GuestLoadedModuleInfo64> dlls{dll};
    const std::vector<runtime::GuestCodeRegion64> regions{
        {imageBase + 0x200U, 0x300U}};

    std::vector<std::pair<std::uint64_t, std::uint64_t>> notifications;
    runtime::GuestApiDispatcher64 dispatcher;
    ok &= expect(dispatcher.registerHandler(
        apiThunk, [&notifications, failDetach](
            cpu::CpuState64& state, cpu::Memory64&) {
            const auto reason =
                state.registers[cpu::registerIndex(cpu::Register64::rdx)];
            notifications.emplace_back(state.gsBase, reason);
            return !(failDetach && reason == 3U);
        }), "registers an observer for actual DLL TLS notifications");

    runtime::GuestThreadScheduler64 scheduler(
        memory, dispatcher, regions, exitAddress, 11U, 0x4000U,
        0x70000000ULL);
    runtime::GuestThreadTlsSchedulerAdapter64 adapter(
        memory, layouts, dlls, executable, regions, dispatcher,
        exitAddress, 11U, 0x72000000ULL,
        0x75000000ULL, 0x76000000ULL,
        0x60000000ULL, 0x70000000ULL);
    adapter.bind(scheduler);

    std::uint32_t first = 0U, second = 0U, error = 0U;
    ok &= expect(scheduler.createThread(workerStart, 0U, first, error) &&
                     scheduler.createThread(workerStart, 0U, second, error),
                 "creates two simultaneously live workers with TLS-bearing DLLs");
    ok &= expect(memory.canWrite(0x70000000ULL, 0x4000U) &&
                     memory.canWrite(0x70005000ULL, 0x4000U),
                 "keeps both scheduler-owned worker stacks mapped after TLS attach callbacks");
    const auto firstTeb = adapter.tebForThread(first);
    const auto secondTeb = adapter.tebForThread(second);
    std::uint64_t firstVector = 0U, secondVector = 0U;
    std::uint64_t firstBlock = 0U, secondBlock = 0U;
    ok &= expect(firstTeb != 0U && secondTeb != 0U && firstTeb != secondTeb &&
                     memory.read64(firstTeb + 0x58U, firstVector) &&
                     memory.read64(secondTeb + 0x58U, secondVector) &&
                     firstVector != 0U && secondVector != 0U &&
                     firstVector != secondVector &&
                     memory.read64(firstVector, firstBlock) &&
                     memory.read64(secondVector, secondBlock) &&
                     firstBlock != 0U && secondBlock != 0U &&
                     firstBlock != secondBlock,
                 "assigns independent TEBs, TLS vectors, and DLL TLS blocks");

    const std::vector<std::uint8_t> firstValue{0x31U};
    const std::vector<std::uint8_t> secondValue{0x72U};
    std::vector<std::uint8_t> observedFirst(1U), observedSecond(1U);
    ok &= expect(memory.writeBytes(firstBlock, firstValue) &&
                     memory.writeBytes(secondBlock, secondValue) &&
                     memory.readBytes(firstBlock, observedFirst) &&
                     memory.readBytes(secondBlock, observedSecond) &&
                     observedFirst == firstValue && observedSecond == secondValue,
                 "keeps simultaneous workers' static TLS block contents isolated");

    ok &= expect(notifications.size() == 2U &&
                     notifications[0U].second == 2U &&
                     notifications[1U].second == 2U &&
                     notifications[0U].first != notifications[1U].first &&
                     ((notifications[0U].first == firstTeb &&
                       notifications[1U].first == secondTeb) ||
                      (notifications[0U].first == secondTeb &&
                       notifications[1U].first == firstTeb)),
                 "executes DLL_THREAD_ATTACH callbacks under each worker's own GS/TEB");

    std::string shutdownError;
    const bool shutdownSucceeded = scheduler.shutdown(shutdownError);
    if (failDetach) {
        ok &= expect(!shutdownSucceeded && adapter.attachedThreadCount() == 2U &&
                         memory.canRead(firstTeb, 1U) &&
                         memory.canRead(secondTeb, 1U) &&
                         memory.canWrite(0x70000000ULL, 0x4000U) &&
                         memory.canWrite(0x70005000ULL, 0x4000U),
                     "retains worker TEB/TLS records and stacks when detach callbacks fail");
        ok &= expect(!adapter.shutdown(shutdownError) &&
                         adapter.attachedThreadCount() == 2U,
                     "refuses to discard failed worker TLS ownership during adapter shutdown");
        return ok;
    }
    ok &= expect(shutdownSucceeded && adapter.attachedThreadCount() == 0U &&
                     !memory.canRead(firstTeb, 1U) &&
                     !memory.canRead(secondTeb, 1U),
                 "runs detach callbacks and releases both workers' TEB/TLS resources");
    ok &= expect(notifications.size() == 4U &&
                     notifications[2U].second == 3U &&
                     notifications[3U].second == 3U &&
                     notifications[2U].first != notifications[3U].first,
                 "executes DLL_THREAD_DETACH once for each worker under its own TEB");
    ok &= expect(adapter.shutdown(shutdownError),
                 "finishes adapter shutdown after scheduler lifecycle cleanup");
    return ok;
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
    ok &= expect(runTlsIsolationFixture(),
                 "integrates two-worker TLS isolation and real DLL notifications");
    ok &= expect(runTlsIsolationFixture(true),
                 "retains guest resources when a real DLL thread-detach callback fails");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
