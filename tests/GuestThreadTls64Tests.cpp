#include "wincompat/runtime/GuestThreadTls64.hpp"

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
struct Seen {
    std::uint64_t image;
    std::uint64_t reason;
    std::uint64_t reserved;
};
}

int main() {
    using namespace wincompat;
    bool ok = true;
    constexpr std::uint64_t exeBase = 0x0000000180000000ULL;
    constexpr std::uint64_t dependencyBase = 0x0000000180100000ULL;
    constexpr std::uint64_t importerBase = 0x0000000180200000ULL;
    constexpr std::uint64_t apiThunk = 0x0000000180300000ULL;
    constexpr std::uint64_t tebBase = 0x0000000070000000ULL;
    constexpr std::uint64_t stackBase = 0x0000000071000000ULL;
    constexpr std::uint64_t exitAddress = 0x0000000072000000ULL;
    constexpr std::uint64_t tlsMin = 0x0000000073000000ULL;
    constexpr std::uint64_t tlsMax = 0x0000000080000000ULL;

    cpu::Memory64 memory(0x40000U);
    ok &= expect(memory.map(exeBase, 0x4000U, {true, true, true}) &&
                 memory.map(dependencyBase, 0x4000U, {true, true, true}) &&
                 memory.map(importerBase, 0x4000U, {true, true, true}) &&
                 memory.map(apiThunk, 0x10U, {true, false, true}) &&
                 memory.map(tebBase, 0x1000U, {true, true, false}),
                 "maps EXE, DLL, API, and TEB fixtures");

    const auto writeNotificationCode = [&](std::uint64_t imageBase,
                                            std::uint64_t codeRva) {
        const auto codeAddress = imageBase + codeRva;
        const auto displacement = static_cast<std::int32_t>(
            static_cast<std::int64_t>(apiThunk) -
            static_cast<std::int64_t>(codeAddress + 5U));
        const auto raw = static_cast<std::uint32_t>(displacement);
        const std::array<std::uint8_t, 11U> code{
            0xE8U,
            static_cast<std::uint8_t>(raw & 0xFFU),
            static_cast<std::uint8_t>((raw >> 8U) & 0xFFU),
            static_cast<std::uint8_t>((raw >> 16U) & 0xFFU),
            static_cast<std::uint8_t>((raw >> 24U) & 0xFFU),
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0xC3U
        };
        return memory.writeBytes(codeAddress, code);
    };
    ok &= expect(writeNotificationCode(exeBase, 0x200U) &&
                 writeNotificationCode(exeBase, 0x300U) &&
                 writeNotificationCode(dependencyBase, 0x200U) &&
                 writeNotificationCode(dependencyBase, 0x300U) &&
                 writeNotificationCode(importerBase, 0x200U) &&
                 writeNotificationCode(importerBase, 0x300U),
                 "writes TLS callback and DllMain notification stubs");

    const pe::TlsDirectory64 exeTls{
        0U, 0U, 0x400U, 0U, 0U, 0U, {0x200U}};
    const pe::TlsDirectory64 dependencyTls{
        0U, 0U, 0x400U, 0U, 0U, 0U, {0x200U}};
    const pe::TlsDirectory64 importerTls{
        0U, 0U, 0x400U, 0U, 0U, 0U, {0x200U}};
    const runtime::GuestLoadedModuleInfo64 executable{
        "main.exe", "main.exe", exeBase, exeBase + 0x300U,
        0x4000U, true, exeTls};
    const runtime::GuestLoadedModuleInfo64 dependency{
        "dependency.dll", "dependency.dll", dependencyBase,
        dependencyBase + 0x300U, 0x4000U, true, dependencyTls};
    const runtime::GuestLoadedModuleInfo64 importer{
        "importer.dll", "importer.dll", importerBase,
        importerBase + 0x300U, 0x4000U, true, importerTls};
    const std::array<runtime::GuestLoadedModuleInfo64, 2U> dlls{
        dependency, importer};
    const std::array<runtime::GuestTlsModuleLayout64, 3U> layouts{{
        {"main.exe", exeBase, true, exeTls},
        {"dependency.dll", dependencyBase, true, dependencyTls},
        {"importer.dll", importerBase, true, importerTls}
    }};
    const std::array<runtime::GuestCodeRegion64, 3U> regions{{
        {exeBase + 0x200U, 0x200U},
        {dependencyBase + 0x200U, 0x200U},
        {importerBase + 0x200U, 0x200U}
    }};

    std::vector<Seen> seen;
    runtime::GuestApiDispatcher64 dispatcher;
    ok &= expect(dispatcher.registerHandler(
        apiThunk, [&seen](cpu::CpuState64& state, cpu::Memory64&) {
            seen.push_back({
                state.registers[cpu::registerIndex(cpu::Register64::rcx)],
                state.registers[cpu::registerIndex(cpu::Register64::rdx)],
                state.registers[cpu::registerIndex(cpu::Register64::r8)]
            });
            return true;
        }), "registers a notification observer");

    runtime::GuestThreadTls64 threadTls;
    const auto attached = threadTls.attach(
        memory, tebBase, layouts, dlls, executable, regions, dispatcher,
        stackBase, 0x1000U, exitAddress, tlsMin, tlsMax);
    ok &= expect(attached.success && attached.callbacksExecuted == 3U &&
                 attached.dllsNotified == 2U &&
                 threadTls.state() == runtime::GuestThreadTlsState64::attached,
                 "runs TLS and DllMain thread-attach notifications");
    ok &= expect(seen.size() == 5U &&
                 seen[0U].image == dependencyBase &&
                 seen[1U].image == dependencyBase &&
                 seen[2U].image == importerBase &&
                 seen[3U].image == importerBase &&
                 seen[4U].image == exeBase,
                 "attaches DLLs dependency-first and EXE TLS callbacks last");
    ok &= expect(seen.size() == 5U &&
                 seen[0U].reason == 2U && seen[1U].reason == 2U &&
                 seen[2U].reason == 2U && seen[3U].reason == 2U &&
                 seen[4U].reason == 2U &&
                 seen[0U].reserved == 0U && seen[1U].reserved == 0U &&
                 seen[2U].reserved == 0U && seen[3U].reserved == 0U &&
                 seen[4U].reserved == 0U,
                 "passes DLL_THREAD_ATTACH with a null reserved argument");

    std::uint64_t published = 0U;
    ok &= expect(memory.read64(tebBase + 0x58U, published) &&
                 published == threadTls.vectorBase() && published != 0U,
                 "publishes the thread-specific TLS vector in its TEB");

    const auto detached = threadTls.detach(
        memory, dlls, executable, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(detached.success && detached.callbacksExecuted == 3U &&
                 detached.dllsNotified == 2U &&
                 threadTls.state() == runtime::GuestThreadTlsState64::detached,
                 "runs TLS and DllMain thread-detach notifications");
    ok &= expect(seen.size() == 10U &&
                 seen[5U].image == exeBase &&
                 seen[6U].image == importerBase &&
                 seen[7U].image == importerBase &&
                 seen[8U].image == dependencyBase &&
                 seen[9U].image == dependencyBase,
                 "detaches EXE first and DLLs in reverse dependency order");
    ok &= expect(seen.size() == 10U &&
                 seen[5U].reason == 3U && seen[6U].reason == 3U &&
                 seen[7U].reason == 3U && seen[8U].reason == 3U &&
                 seen[9U].reason == 3U &&
                 seen[5U].reserved == 0U && seen[6U].reserved == 0U &&
                 seen[7U].reserved == 0U && seen[8U].reserved == 0U &&
                 seen[9U].reserved == 0U,
                 "passes DLL_THREAD_DETACH with a null reserved argument");
    ok &= expect(memory.read64(tebBase + 0x58U, published) &&
                 published == 0U &&
                 threadTls.vectorBase() == 0U,
                 "clears the TEB TLS vector and releases thread TLS mappings");

    const auto duplicate = threadTls.detach(
        memory, dlls, executable, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(!duplicate.success && seen.size() == 10U,
                 "rejects duplicate thread-detach notifications");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
