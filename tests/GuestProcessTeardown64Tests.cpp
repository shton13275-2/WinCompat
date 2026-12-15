#include "wincompat/runtime/GuestProcessTeardown64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}

struct Notification {
    std::uint64_t imageBase;
    std::uint64_t reason;
    std::uint64_t reserved;
};
}

int main() {
    using namespace wincompat;
    bool ok = true;
    constexpr std::uint64_t exeBase = 0x0000000186100000ULL;
    constexpr std::uint64_t dependencyBase = 0x0000000186200000ULL;
    constexpr std::uint64_t importerBase = 0x0000000186300000ULL;
    constexpr std::uint64_t codeBase = 0x0000000186400000ULL;
    constexpr std::uint64_t apiThunk = 0x0000000186500000ULL;
    constexpr std::uint64_t tebBase = 0x000000007A100000ULL;
    constexpr std::uint64_t tlsVectorBase = 0x000000007A200000ULL;
    constexpr std::uint64_t stackBase = 0x000000007A300000ULL;
    constexpr std::uint64_t exitAddress = 0x000000007A400000ULL;

    cpu::Memory64 memory(0x10000U);
    ok &= expect(memory.map(exeBase, 0x1000U, {true, true, false}) &&
                 memory.map(dependencyBase, 0x1000U, {true, true, false}) &&
                 memory.map(importerBase, 0x1000U, {true, true, false}) &&
                 memory.map(codeBase, 0x100U, {true, true, false}) &&
                 memory.map(apiThunk, 0x10U, {true, false, true}) &&
                 memory.map(tebBase, 0x1000U, {true, true, false}) &&
                 memory.map(tlsVectorBase, 8U, {true, true, false}) &&
                 memory.write64(tebBase + 0x58U, tlsVectorBase),
                 "maps modules, code, TEB, and process TLS vector");

    const auto displacement = static_cast<std::int32_t>(
        static_cast<std::int64_t>(apiThunk) -
        static_cast<std::int64_t>(codeBase + 5U));
    const auto raw = static_cast<std::uint32_t>(displacement);
    const std::array<std::uint8_t, 11U> code{
        0xE8U,
        static_cast<std::uint8_t>(raw & 0xFFU),
        static_cast<std::uint8_t>((raw >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 24U) & 0xFFU),
        0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0xC3U
    };
    ok &= expect(memory.writeBytes(codeBase, code) &&
                 memory.protect(codeBase, 0x100U, {true, false, true}),
                 "installs shared callback and DllMain notification code");

    std::vector<Notification> notifications;
    runtime::GuestApiDispatcher64 dispatcher;
    ok &= expect(dispatcher.registerHandler(
        apiThunk, [&notifications](cpu::CpuState64& state, cpu::Memory64&) {
            notifications.push_back({
                state.registers[cpu::registerIndex(cpu::Register64::rcx)],
                state.registers[cpu::registerIndex(cpu::Register64::rdx)],
                state.registers[cpu::registerIndex(cpu::Register64::r8)]
            });
            return true;
        }), "registers notification observer");

    const runtime::GuestLoadedModuleInfo64 dependency{
        "dependency.dll", "dependency.dll", dependencyBase,
        codeBase, 0x400000U, true,
        pe::TlsDirectory64{0U, 0U, 0U, 0U, 0U, 0U,
            {codeBase - dependencyBase}}
    };
    const runtime::GuestLoadedModuleInfo64 importer{
        "importer.dll", "importer.dll", importerBase,
        codeBase, 0x400000U, true,
        pe::TlsDirectory64{0U, 0U, 0U, 0U, 0U, 0U,
            {codeBase - importerBase}}
    };
    const runtime::GuestLoadedModuleInfo64 executable{
        "main.exe", "main.exe", exeBase, 0U, 0x400000U, true,
        pe::TlsDirectory64{0U, 0U, 0U, 0U, 0U, 0U,
            {codeBase - exeBase}}
    };
    const std::array<runtime::GuestLoadedModuleInfo64, 2U> dlls{
        dependency, importer
    };
    const std::array<runtime::GuestCodeRegion64, 1U> regions{{
        {codeBase, code.size()}
    }};

    runtime::GuestProcessStartupResult64 startup{};
    startup.success = true;
    startup.tebBase = tebBase;
    startup.tlsVectorBase = tlsVectorBase;
    startup.tlsVectorSize = 8U;

    runtime::GuestProcessTeardown64 teardown;
    const auto result = teardown.teardown(
        memory, startup, dlls, executable, regions, dispatcher,
        stackBase, 0x1000U, exitAddress, true);
    ok &= expect(result.success && result.callbacksExecuted == 3U &&
                 result.dllsDetached == 2U,
                 "notifies EXE and DLL TLS callbacks and detaches both DLLs");
    ok &= expect(notifications.size() == 5U &&
                 notifications[0U].imageBase == exeBase &&
                 notifications[1U].imageBase == importerBase &&
                 notifications[2U].imageBase == importerBase &&
                 notifications[3U].imageBase == dependencyBase &&
                 notifications[4U].imageBase == dependencyBase,
                 "runs EXE callbacks first and DLL detach in reverse dependency order");
    ok &= expect(notifications.size() == 5U &&
                 notifications[0U].reason == 0U &&
                 notifications[1U].reason == 0U &&
                 notifications[2U].reason == 0U &&
                 notifications[3U].reason == 0U &&
                 notifications[4U].reason == 0U &&
                 notifications[0U].reserved == 0U &&
                 notifications[1U].reserved == 0U &&
                 notifications[2U].reserved == 1U &&
                 notifications[3U].reserved == 0U &&
                 notifications[4U].reserved == 1U,
                 "passes detach reason and process-termination reserved pointer correctly");
    std::uint64_t publishedVector = 1U;
    ok &= expect(memory.read64(tebBase + 0x58U, publishedVector) &&
                 publishedVector == 0U &&
                 !memory.canRead(tlsVectorBase, 1U) &&
                 !startup.success &&
                 teardown.state() == runtime::GuestProcessTeardownState64::released,
                 "releases TLS storage only after detach notifications complete");

    const auto repeated = teardown.teardown(
        memory, startup, dlls, executable, regions, dispatcher,
        stackBase, 0x1000U, exitAddress, true);
    ok &= expect(!repeated.success && notifications.size() == 5U,
                 "rejects duplicate teardown notifications");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
