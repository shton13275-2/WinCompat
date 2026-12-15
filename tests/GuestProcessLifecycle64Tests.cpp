#include "wincompat/runtime/GuestProcessLifecycle64.hpp"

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
    constexpr std::uint64_t imageBase = 0x0000000187100000ULL;
    constexpr std::uint64_t codeBase = imageBase + 0x1000U;
    constexpr std::uint64_t stackBase = 0x000000007A500000ULL;
    constexpr std::uint64_t pebBase = 0x000000007A600000ULL;
    constexpr std::uint64_t tebBase = 0x000000007A601000ULL;
    constexpr std::uint64_t exitAddress = 0x000000007A700000ULL;

    cpu::Memory64 memory(0x10000U);
    ok &= expect(memory.map(imageBase, 0x1000U, {true, true, false}) &&
                     memory.map(codeBase, 0x1000U, {true, false, true}) &&
                     memory.map(stackBase, 0x4000U, {true, true, false}) &&
                     memory.map(pebBase, 0x1000U, {true, true, false}) &&
                     memory.map(tebBase, 0x1000U, {true, true, false}),
                 "maps the primary image, stack, PEB, and TEB");

    runtime::GuestProcessBootstrapResult64 bootstrap{};
    bootstrap.valid = true;
    bootstrap.image.valid = true;
    bootstrap.image.imageBase = imageBase;
    bootstrap.image.entryPoint = codeBase;
    bootstrap.image.hasEntryPoint = true;
    bootstrap.image.sections.push_back({
        ".text", codeBase, 0x1000U, 0x1000U, 0x1000U, 0x60000020U});
    bootstrap.codeRegions.push_back({codeBase, 0x1000U});
    bootstrap.headerSize = 0x1000U;
    bootstrap.stackBase = stackBase;
    bootstrap.stackSize = 0x4000U;
    bootstrap.exitAddress = exitAddress;
    bootstrap.pebBase = pebBase;
    bootstrap.tebBase = tebBase;

    runtime::GuestProcessStartupResult64 startup{};
    startup.success = true;
    startup.tebBase = tebBase;
    startup.initialState.rip = codeBase;
    startup.initialState.gsBase = tebBase;
    startup.initialState.registers[
        cpu::registerIndex(cpu::Register64::rsp)] = stackBase + 0x4000U;

    runtime::GuestLoadedModuleInfo64 executable{};
    executable.baseName = "sample.exe";
    executable.fullName = "C:/sample.exe";
    executable.imageBase = imageBase;
    executable.entryPoint = codeBase;
    executable.imageSize = 0x2000U;

    const runtime::GuestCodeRegion64 codeRegion{codeBase, 0x1000U};
    runtime::GuestApiDispatcher64 dispatcher;
    runtime::GuestThreadScheduler64 scheduler(
        memory, dispatcher,
        std::span<const runtime::GuestCodeRegion64>(&codeRegion, 1U),
        exitAddress, 1U, 0x4000U, 0x7B000000ULL);
    const std::vector<runtime::GuestTlsModuleLayout64> layouts{
        {executable.baseName, executable.imageBase, false, {}}};
    runtime::GuestThreadTlsSchedulerAdapter64 threadTls(
        memory, layouts, {}, executable, {codeRegion}, dispatcher,
        exitAddress, 1U, pebBase);
    threadTls.bind(scheduler);
    runtime::GuestProcessExecutionSession64 primary(startup);
    runtime::GuestProcessThreadCoordinator64 coordinator(
        primary, scheduler, memory,
        std::span<const runtime::GuestCodeRegion64>(&codeRegion, 1U),
        dispatcher, exitAddress);
    runtime::VirtualFileSystem fileSystem(1024U * 1024U);
    runtime::ApiRegistry registry;
    runtime::GuestModuleManager64 modules(memory, fileSystem, registry);
    runtime::GuestProcessTeardown64 processTeardown;
    runtime::GuestProcessLifecycle64 lifecycle;

    const auto result = lifecycle.shutdown(
        memory, coordinator, threadTls, processTeardown, startup,
        modules, bootstrap, executable, dispatcher);
    ok &= expect(result.success &&
                     result.state == runtime::GuestProcessLifecycleState64::released &&
                     lifecycle.state() == runtime::GuestProcessLifecycleState64::released,
                 "runs worker, process TLS, DLL, and bootstrap cleanup in order");
    ok &= expect(memory.mappedBytes() == 0U,
                 "releases all primary process mappings after lifecycle completion");
    const auto repeated = lifecycle.shutdown(
        memory, coordinator, threadTls, processTeardown, startup,
        modules, bootstrap, executable, dispatcher);
    ok &= expect(repeated.success &&
                     repeated.state == runtime::GuestProcessLifecycleState64::released,
                 "allows an idempotent repeated lifecycle shutdown");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
