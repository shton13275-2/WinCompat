#include "wincompat/runtime/GuestProcessStartup64.hpp"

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
                 dllTlsIndex[0U] == 0U && exeTlsIndex[0U] == 1U,
                 "publishes one DLL+EXE TLS vector with dense module indices");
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

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
