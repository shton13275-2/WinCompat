#include "wincompat/runtime/GuestTlsCallbackRunner64.hpp"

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
}

int main() {
    using namespace wincompat;
    bool ok = true;
    constexpr std::uint64_t codeBase = 0x0000000142001000ULL;
    constexpr std::uint64_t apiThunk = 0x0000000142002000ULL;
    constexpr std::uint64_t stackBase = 0x0000000076000000ULL;
    constexpr std::uint64_t tebBase = 0x0000000077000000ULL;
    constexpr std::uint64_t tlsVectorBase = 0x0000000077100000ULL;
    constexpr std::uint64_t exitAddress = 0x0000000078000000ULL;
    constexpr std::uint64_t firstImage = 0x0000000143000000ULL;
    constexpr std::uint64_t secondImage = 0x0000000144000000ULL;

    cpu::Memory64 memory(0x10000U);
    ok &= expect(memory.map(codeBase, 0x100U, {true, true, false}) &&
                     memory.map(apiThunk, 0x10U, {true, false, true}) &&
                     memory.map(tebBase, 0x1000U, {true, true, false}) &&
                     memory.map(tlsVectorBase, 0x1000U, {true, true, false}) &&
                     memory.map(firstImage, 0x1000U, {true, true, false}) &&
                     memory.map(secondImage, 0x1000U, {true, true, false}) &&
                     memory.write64(tebBase + 0x58U, tlsVectorBase),
                 "maps callback code, API thunk, TEB, and published TLS vector");
    // call apiThunk; ret. The thunk observes the Windows x64 callback ABI.
    const std::array<std::uint8_t, 6> callbackCode{
        0xE8U, 0xFBU, 0x0FU, 0x00U, 0x00U, 0xC3U
    };
    ok &= expect(memory.writeBytes(codeBase, callbackCode) &&
                     memory.protect(codeBase, 0x100U, {true, false, true}),
                 "installs an executable TLS callback fixture");

    std::vector<std::uint64_t> observedImages;
    bool argumentsValid = true;
    bool stackAbiValid = true;
    std::uint32_t expectedReason = 1U;
    runtime::GuestApiDispatcher64 dispatcher;
    ok &= expect(dispatcher.registerHandler(
                     apiThunk,
                     [&observedImages, &argumentsValid, &stackAbiValid,
                      &expectedReason](
                         cpu::CpuState64& state, cpu::Memory64& memory) {
                         const auto rcx = state.registers[
                             cpu::registerIndex(cpu::Register64::rcx)];
                         const auto rdx = state.registers[
                             cpu::registerIndex(cpu::Register64::rdx)];
                         const auto r8 = state.registers[
                             cpu::registerIndex(cpu::Register64::r8)];
                         const auto rsp = state.registers[
                             cpu::registerIndex(cpu::Register64::rsp)];
                         argumentsValid = argumentsValid &&
                             rdx == expectedReason && r8 == 0U &&
                             state.gsBase == tebBase;
                         stackAbiValid = stackAbiValid && (rsp & 0xFULL) == 0U &&
                             memory.canWrite(rsp + 16U, 32U);
                         observedImages.push_back(rcx);
                         return true;
                     }),
                 "registers an observer for TLS callback arguments");

    const std::array<runtime::GuestCodeRegion64, 1> regions{{
        {codeBase, callbackCode.size()}
    }};
    const std::array<runtime::GuestTlsCallback64, 2> callbacks{{
        {"dependency.dll", firstImage, codeBase},
        {"importer.dll", secondImage, codeBase}
    }};
    const auto result = runtime::executeGuestTlsCallbacks64(
        memory, tebBase, callbacks, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(result.success && result.callbacksExecuted == 2U,
                 "executes TLS callbacks in the supplied dependency-first order");
    ok &= expect(argumentsValid && observedImages.size() == 2U &&
                     observedImages[0U] == firstImage &&
                     observedImages[1U] == secondImage,
                 "passes image base, process-attach reason, null reserved, and TEB GS base");
    ok &= expect(stackAbiValid,
                 "provides aligned entry RSP and 32-byte x64 shadow space");
    ok &= expect(!memory.canRead(stackBase, 1U),
                 "releases the temporary callback stack after execution");

    expectedReason = 0U;
    const auto detached = runtime::executeGuestTlsCallbacks64(
        memory, tebBase, callbacks, regions, dispatcher,
        stackBase, 0x1000U, exitAddress, 100000U, 0U);
    ok &= expect(detached.success && detached.callbacksExecuted == 2U &&
                     argumentsValid && !memory.canRead(stackBase, 1U),
                 "passes DLL_PROCESS_DETACH to TLS callbacks");

    constexpr std::uint64_t truncatedCallback = codeBase + 0x2000U;
    const std::array<std::uint8_t, 1> truncatedCode{0x48U};
    ok &= expect(memory.map(truncatedCallback, 0x10U, {true, true, false}) &&
                     memory.writeBytes(truncatedCallback, truncatedCode) &&
                     memory.protect(truncatedCallback, 0x10U, {true, false, true}),
                 "installs a deliberately truncated callback instruction");
    const std::array<runtime::GuestCodeRegion64, 2> failureRegions{{
        {codeBase, callbackCode.size()}, {truncatedCallback, truncatedCode.size()}
    }};
    const std::array<runtime::GuestTlsCallback64, 2> failingCallbacks{{
        {"dependency.dll", firstImage, codeBase},
        {"importer.dll", secondImage, truncatedCallback}
    }};
    const auto failed = runtime::executeGuestTlsCallbacks64(
        memory, tebBase, failingCallbacks, failureRegions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(!failed.success && failed.callbacksExecuted == 1U &&
                     failed.failedModule == "importer.dll" &&
                     !memory.canRead(stackBase, 1U),
                 "stops at the failing callback, reports its module, and releases the stack");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
