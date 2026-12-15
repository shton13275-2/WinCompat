#include "wincompat/runtime/GuestProcessStartup64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <utility>
#include <vector>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}

std::array<std::uint8_t, 11> makeCallThenReturn(
    std::uint64_t entry, std::uint64_t thunk) {
    const auto displacement = static_cast<std::int32_t>(
        static_cast<std::int64_t>(thunk) -
        static_cast<std::int64_t>(entry + 5U));
    const auto raw = static_cast<std::uint32_t>(displacement);
    return {
        0xE8U,
        static_cast<std::uint8_t>(raw & 0xFFU),
        static_cast<std::uint8_t>((raw >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 24U) & 0xFFU),
        0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0xC3U
    };
}
}

int main() {
    using namespace wincompat;
    bool ok = true;
    constexpr std::uint64_t dllBase = 0x0000000181000000ULL;
    constexpr std::uint64_t exeBase = 0x0000000182000000ULL;
    constexpr std::uint64_t dllEntry = dllBase + 0x1000U;
    constexpr std::uint64_t exeEntry = exeBase + 0x1000U;
    constexpr std::uint64_t exeTlsCallback = exeBase + 0x1100U;
    constexpr std::uint64_t apiThunk = 0x0000000183000000ULL;
    constexpr std::uint64_t tebBase = 0x000000007C200000ULL;
    constexpr std::uint64_t stackBase = 0x000000007D200000ULL;
    constexpr std::uint64_t exitAddress = 0x000000007E200000ULL;

    cpu::Memory64 memory(0x10000U);
    ok &= expect(memory.map(dllBase, 0x1000U, {true, true, false}) &&
                 memory.map(exeBase, 0x1000U, {true, true, false}) &&
                 memory.map(dllEntry, 0x200U, {true, true, true}) &&
                 memory.map(exeEntry, 0x200U, {true, true, true}) &&
                 memory.map(apiThunk, 0x10U, {true, false, true}) &&
                 memory.map(tebBase, 0x1000U, {true, true, false}),
                 "maps DLL/EXE images, executable code, API thunk, and TEB");

    const auto dllCode = makeCallThenReturn(dllEntry, apiThunk);
    const auto exeCallbackCode = makeCallThenReturn(exeTlsCallback, apiThunk);
    ok &= expect(memory.writeBytes(dllEntry, dllCode) &&
                 memory.writeBytes(exeTlsCallback, exeCallbackCode) &&
                 memory.protect(dllEntry, 0x200U, {true, false, true}) &&
                 memory.protect(exeEntry, 0x200U, {true, false, true}),
                 "installs DLL entry point and EXE TLS callback code");

    std::vector<std::uint64_t> guestCalls;
    runtime::GuestApiDispatcher64 dispatcher;
    ok &= expect(dispatcher.registerHandler(
        apiThunk, [&guestCalls](cpu::CpuState64& state, cpu::Memory64&) {
            guestCalls.push_back(state.registers[
                cpu::registerIndex(cpu::Register64::rcx)]);
            return true;
        }), "registers a guest-call observer");

    runtime::GuestProcessBootstrapResult64 bootstrap{};
    bootstrap.valid = true;
    bootstrap.image.imageBase = exeBase;
    bootstrap.image.entryPoint = exeEntry;
    bootstrap.image.hasEntryPoint = true;
    bootstrap.tebBase = tebBase;
    bootstrap.initialState.rip = exeEntry;
    bootstrap.initialState.gsBase = tebBase;
    bootstrap.initialState.registers[
        cpu::registerIndex(cpu::Register64::rsp)] = 0x000000007D2FF000ULL;

    const runtime::GuestLoadedModuleInfo64 dll{
        "startup.dll", "startup.dll", dllBase, dllEntry, 0x2000U, true,
        pe::TlsDirectory64{0U, 0U, 0x200U, 0U, 0U, 0U, {}}
    };
    const runtime::GuestLoadedModuleInfo64 executable{
        "main.exe", "main.exe", exeBase, exeEntry, 0x2000U, true,
        pe::TlsDirectory64{0U, 0U, 0x200U, 0U, 0U, 0U, {0x1100U}}
    };
    const std::array<runtime::GuestLoadedModuleInfo64, 1> dlls{dll};
    const std::array<runtime::GuestCodeRegion64, 2> codeRegions{{
        {dllEntry, dllCode.size()},
        {exeEntry, 0x200U}
    }};

    runtime::GuestProcessStartup64 startup;
    const auto result = startup.initialize(
        memory, bootstrap, dlls, executable,
        0x0000000060000000ULL, 0x0000000061000000ULL,
        codeRegions, dispatcher, stackBase, 0x1000U, exitAddress);

    std::uint64_t tlsVectorDllBlock = 0U;
    std::uint64_t tlsVectorExeBlock = 0U;
    std::array<std::uint8_t, 4U> dllTlsIndex{};
    std::array<std::uint8_t, 4U> exeTlsIndex{};
    const bool combinedTlsPublished = result.tlsBlockBases.size() == 2U &&
        memory.read64(result.tlsVectorBase, tlsVectorDllBlock) &&
        memory.read64(result.tlsVectorBase + 8U, tlsVectorExeBlock) &&
        memory.readBytes(dllBase + 0x200U, dllTlsIndex) &&
        memory.readBytes(exeBase + 0x200U, exeTlsIndex);
    ok &= expect(combinedTlsPublished &&
                 tlsVectorDllBlock == result.tlsBlockBases[0U] &&
                 tlsVectorExeBlock == result.tlsBlockBases[1U] &&
                 exeTlsIndex[0U] == 0U && dllTlsIndex[0U] == 1U,
                 "reserves static TLS index zero for the primary EXE");
    ok &= expect(result.success && result.dllsInitialized == 1U &&
                 result.callbacksExecuted == 1U,
                 "initializes DLL process attach then EXE TLS callback");
    ok &= expect(guestCalls.size() == 2U &&
                 guestCalls[0U] == dllBase &&
                 guestCalls[1U] == exeBase,
                 "executes DLL DllMain before the primary EXE TLS callback");
    ok &= expect(result.initialState.rip == exeEntry &&
                 result.initialState.gsBase == tebBase &&
                 startup.state() == runtime::GuestProcessStartupState64::ready,
                 "returns the bootstrapped CPU state for EXE entry handoff");

    const auto repeated = startup.initialize(
        memory, bootstrap, dlls, executable,
        0x0000000060000000ULL, 0x0000000061000000ULL,
        codeRegions, dispatcher, stackBase, 0x1000U, exitAddress);
    ok &= expect(!repeated.success && guestCalls.size() == 2U,
                 "rejects duplicate process startup initialization");

    std::uint64_t publishedTlsVector = 0U;
    const auto mappingsBeforeTeardown = memory.regionCount();
    ok &= expect(memory.read64(tebBase + 0x58U, publishedTlsVector) &&
                 publishedTlsVector == result.tlsVectorBase &&
                 result.tlsBlockBases.size() == 2U &&
                 result.tlsBlockSizes.size() == 2U,
                 "retains ownership metadata for process TLS mappings");
    auto teardown = result;
    ok &= expect(runtime::releaseGuestProcessTls64(memory, teardown) &&
                 memory.read64(tebBase + 0x58U, publishedTlsVector) &&
                 publishedTlsVector == 0U &&
                 !teardown.success &&
                 teardown.tlsVectorBase == 0U &&
                 teardown.tlsBlockBases.empty() &&
                 teardown.tlsBlockSizes.empty() &&
                 memory.regionCount() + 3U == mappingsBeforeTeardown,
                 "clears the TEB TLS pointer and releases owned TLS mappings");
    ok &= expect(runtime::releaseGuestProcessTls64(memory, teardown),
                 "allows idempotent repeated TLS teardown");

    {
        constexpr std::uint64_t firstDllBase = 0x0000000184000000ULL;
        constexpr std::uint64_t secondDllBase = 0x0000000185000000ULL;
        constexpr std::uint64_t failedExeBase = 0x0000000186000000ULL;
        constexpr std::uint64_t firstDllEntry = firstDllBase + 0x1000U;
        constexpr std::uint64_t secondDllEntry = secondDllBase + 0x1000U;
        constexpr std::uint64_t failedExeEntry = failedExeBase + 0x1000U;
        constexpr std::uint64_t failureThunk = 0x0000000187000000ULL;
        constexpr std::uint64_t failureTeb = 0x000000007C300000ULL;

        cpu::Memory64 failureMemory(0x10000U);
        ok &= expect(
            failureMemory.map(firstDllBase, 0x1000U, {true, true, false}) &&
                failureMemory.map(secondDllBase, 0x1000U, {true, true, false}) &&
                failureMemory.map(failedExeBase, 0x1000U, {true, true, false}) &&
                failureMemory.map(firstDllEntry, 0x200U, {true, true, true}) &&
                failureMemory.map(failureThunk, 0x10U, {true, false, true}) &&
                failureMemory.map(failureTeb, 0x1000U, {true, true, false}),
            "maps the process-startup rollback fixture");
        const auto firstDllCode = makeCallThenReturn(firstDllEntry, failureThunk);
        ok &= expect(failureMemory.writeBytes(firstDllEntry, firstDllCode) &&
                         failureMemory.protect(
                             firstDllEntry, 0x200U, {true, false, true}),
                     "installs the first DLL entry point");

        std::vector<std::pair<std::uint64_t, std::uint64_t>> dllNotifications;
        runtime::GuestApiDispatcher64 failureDispatcher;
        ok &= expect(failureDispatcher.registerHandler(
            failureThunk,
            [&dllNotifications](cpu::CpuState64& state, cpu::Memory64&) {
                dllNotifications.emplace_back(
                    state.registers[cpu::registerIndex(cpu::Register64::rcx)],
                    state.registers[cpu::registerIndex(cpu::Register64::rdx)]);
                return true;
            }), "registers the first DLL initialization observer");

        runtime::GuestProcessBootstrapResult64 failureBootstrap{};
        failureBootstrap.valid = true;
        failureBootstrap.image.imageBase = failedExeBase;
        failureBootstrap.image.entryPoint = failedExeEntry;
        failureBootstrap.image.hasEntryPoint = true;
        failureBootstrap.tebBase = failureTeb;
        failureBootstrap.initialState.rip = failedExeEntry;
        failureBootstrap.initialState.gsBase = failureTeb;

        const runtime::GuestLoadedModuleInfo64 firstDll{
            "first.dll", "first.dll", firstDllBase, firstDllEntry, 0x2000U, true,
            pe::TlsDirectory64{0U, 0U, 0x100U, 0U, 0U, 0U, {0x1000U}}
        };
        const runtime::GuestLoadedModuleInfo64 secondDll{
            "second.dll", "second.dll", secondDllBase, secondDllEntry,
            0x2000U, true,
            pe::TlsDirectory64{0U, 0U, 0x100U, 0U, 0U, 0U, {}}
        };
        const runtime::GuestLoadedModuleInfo64 failedExecutable{
            "failed.exe", "failed.exe", failedExeBase, failedExeEntry,
            0x2000U, false, {}
        };
        const std::array<runtime::GuestLoadedModuleInfo64, 2> failureDlls{{
            firstDll, secondDll
        }};
        const std::array<runtime::GuestCodeRegion64, 1> failureCodeRegions{{
            {firstDllEntry, firstDllCode.size()}
        }};
        runtime::GuestProcessStartup64 failedStartup;
        const auto baselineRegions = failureMemory.regionCount();
        const auto failedResult = failedStartup.initialize(
            failureMemory, failureBootstrap, failureDlls, failedExecutable,
            0x0000000062000000ULL, 0x0000000063000000ULL,
            failureCodeRegions, failureDispatcher, 0x000000007D300000ULL,
            0x1000U, 0x000000007E300000ULL);

        std::uint64_t failedTlsVector = 1U;
        ok &= expect(!failedResult.success && failedResult.dllsInitialized == 1U &&
                         failedStartup.state() ==
                             runtime::GuestProcessStartupState64::failed,
                     "fails startup when a later DLL entry point is unavailable");
        ok &= expect(dllNotifications.size() == 4U &&
                         dllNotifications[0U] ==
                             std::pair<std::uint64_t, std::uint64_t>{firstDllBase, 1U} &&
                         dllNotifications[1U] ==
                             std::pair<std::uint64_t, std::uint64_t>{firstDllBase, 1U} &&
                         dllNotifications[2U] ==
                             std::pair<std::uint64_t, std::uint64_t>{firstDllBase, 0U} &&
                         dllNotifications[3U] ==
                             std::pair<std::uint64_t, std::uint64_t>{firstDllBase, 0U},
                     "rolls back DLL attach and TLS callbacks in reverse notification order after a later DLL failure");
        ok &= expect(failureMemory.read64(failureTeb + 0x58U, failedTlsVector) &&
                         failedTlsVector == 0U &&
                         failureMemory.regionCount() == baselineRegions,
                     "rolls back all process TLS mappings and clears the TEB vector after DLL startup failure");
    }

    {
        constexpr std::uint64_t firstBase = 0x0000000188000000ULL;
        constexpr std::uint64_t secondBase = 0x0000000189000000ULL;
        constexpr std::uint64_t exeFailureBase = 0x000000018A000000ULL;
        constexpr std::uint64_t firstCallback = firstBase + 0x1000U;
        constexpr std::uint64_t secondCallback = secondBase + 0x1000U;
        constexpr std::uint64_t observerThunk = 0x000000018B000000ULL;
        constexpr std::uint64_t rollbackTeb = 0x000000007C400000ULL;
        cpu::Memory64 rollbackMemory(0x10000U);
        ok &= expect(
            rollbackMemory.map(firstBase, 0x1000U, {true, true, false}) &&
                rollbackMemory.map(secondBase, 0x1000U, {true, true, false}) &&
                rollbackMemory.map(exeFailureBase, 0x1000U, {true, true, false}) &&
                rollbackMemory.map(firstCallback, 0x200U, {true, true, true}) &&
                rollbackMemory.map(secondCallback, 0x200U, {true, true, true}) &&
                rollbackMemory.map(observerThunk, 0x10U, {true, false, true}) &&
                rollbackMemory.map(rollbackTeb, 0x1000U, {true, true, false}),
            "maps the TLS callback failure rollback fixture");
        const auto firstCode = makeCallThenReturn(firstCallback, observerThunk);
        const auto secondCode = makeCallThenReturn(secondCallback, observerThunk);
        ok &= expect(rollbackMemory.writeBytes(firstCallback, firstCode) &&
                         rollbackMemory.writeBytes(secondCallback, secondCode) &&
                         rollbackMemory.protect(firstCallback, 0x200U,
                                                {true, false, true}) &&
                         rollbackMemory.protect(secondCallback, 0x200U,
                                                {true, false, true}),
                     "installs two TLS callbacks sharing an observer thunk");
        std::vector<std::pair<std::uint64_t, std::uint64_t>> notifications;
        runtime::GuestApiDispatcher64 rollbackDispatcher;
        ok &= expect(rollbackDispatcher.registerHandler(
            observerThunk, [&notifications](cpu::CpuState64& state,
                                           cpu::Memory64&) {
                notifications.emplace_back(
                    state.registers[cpu::registerIndex(cpu::Register64::rcx)],
                    state.registers[cpu::registerIndex(cpu::Register64::rdx)]);
                return true;
            }), "registers the TLS attach/detach observer");
        runtime::GuestProcessBootstrapResult64 rollbackBootstrap{};
        rollbackBootstrap.valid = true;
        rollbackBootstrap.image.imageBase = exeFailureBase;
        rollbackBootstrap.image.entryPoint = exeFailureBase + 0x800U;
        rollbackBootstrap.tebBase = rollbackTeb;
        const runtime::GuestLoadedModuleInfo64 firstModule{
            "first.dll", "first.dll", firstBase, 0U, 0x2000U, true,
            pe::TlsDirectory64{0U, 0U, 0x100U, 0U, 0U, 0U, {0x1000U}}
        };
        const runtime::GuestLoadedModuleInfo64 secondModule{
            "second.dll", "second.dll", secondBase, 0U, 0x2000U, true,
            pe::TlsDirectory64{0U, 0U, 0x100U, 0U, 0U, 0U, {0x1000U}}
        };
        const runtime::GuestLoadedModuleInfo64 failedExe{
            "failed.exe", "failed.exe", exeFailureBase,
            exeFailureBase + 0x800U, 0x2000U, false, {}
        };
        const std::array<runtime::GuestLoadedModuleInfo64, 2> rollbackDlls{{
            firstModule, secondModule
        }};
        const std::array<runtime::GuestCodeRegion64, 2> rollbackRegions{{
            {firstCallback, firstCode.size()},
            {secondCallback, secondCode.size()}
        }};
        runtime::GuestProcessStartup64 rollbackStartup;
        const auto rollbackBaseline = rollbackMemory.regionCount();
        const auto rollbackResult = rollbackStartup.initialize(
            rollbackMemory, rollbackBootstrap, rollbackDlls, failedExe,
            0x0000000064000000ULL, 0x0000000065000000ULL,
            rollbackRegions, rollbackDispatcher, 0x000000007D400000ULL,
            0x1000U, 0x000000007E400000ULL);
        ok &= expect(!rollbackResult.success && notifications.size() == 6U &&
                         notifications[0U] == std::pair<std::uint64_t, std::uint64_t>{firstBase, 1U} &&
                         notifications[1U] == std::pair<std::uint64_t, std::uint64_t>{secondBase, 1U} &&
                         notifications[2U] == std::pair<std::uint64_t, std::uint64_t>{secondBase, 0U} &&
                         notifications[3U] == std::pair<std::uint64_t, std::uint64_t>{firstBase, 0U} &&
                         notifications[4U] == std::pair<std::uint64_t, std::uint64_t>{secondBase, 0U} &&
                         notifications[5U] == std::pair<std::uint64_t, std::uint64_t>{firstBase, 0U},
                     "rolls back completed DLL attach notifications in exact reverse order after a later TLS callback fails");
        std::uint64_t rollbackVector = 1U;
        ok &= expect(rollbackMemory.read64(rollbackTeb + 0x58U, rollbackVector) &&
                         rollbackVector == 0U &&
                         rollbackMemory.regionCount() == rollbackBaseline,
                     "releases static TLS after TLS callback failure rollback");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
