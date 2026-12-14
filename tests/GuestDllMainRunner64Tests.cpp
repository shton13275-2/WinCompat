#include "wincompat/runtime/GuestDllMainRunner64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main() {
    using namespace wincompat;
    bool ok = true;
    constexpr std::uint64_t codeBase = 0x0000000145001000ULL;
    constexpr std::uint64_t apiThunk = 0x0000000145002000ULL;
    constexpr std::uint64_t falseEntry = 0x0000000145003000ULL;
    constexpr std::uint64_t stackBase = 0x0000000079000000ULL;
    constexpr std::uint64_t tebBase = 0x000000007A000000ULL;
    constexpr std::uint64_t exitAddress = 0x000000007B000000ULL;
    constexpr std::uint64_t imageBase = 0x0000000146000000ULL;

    cpu::Memory64 memory(0x10000U);
    ok &= expect(memory.map(codeBase, 0x100U, {true, true, false}) &&
                     memory.map(apiThunk, 0x10U, {true, false, true}) &&
                     memory.map(falseEntry, 0x10U, {true, true, false}) &&
                     memory.map(tebBase, 0x1000U, {true, true, false}) &&
                     memory.map(imageBase, 0x1000U, {true, true, false}),
                 "maps DllMain code, image, TEB, and API thunk");
    // call apiThunk; mov eax, 1; ret
    const std::array<std::uint8_t, 11> successCode{
        0xE8U, 0xFBU, 0x0FU, 0x00U, 0x00U,
        0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0xC3U
    };
    const std::array<std::uint8_t, 6> falseCode{
        0xB8U, 0x00U, 0x00U, 0x00U, 0x00U, 0xC3U
    };
    ok &= expect(memory.writeBytes(codeBase, successCode) &&
                     memory.protect(codeBase, 0x100U, {true, false, true}) &&
                     memory.writeBytes(falseEntry, falseCode) &&
                     memory.protect(falseEntry, 0x10U, {true, false, true}),
                 "installs TRUE and FALSE DllMain fixtures");

    bool abiValid = true;
    runtime::GuestApiDispatcher64 dispatcher;
    ok &= expect(dispatcher.registerHandler(
                     apiThunk, [&abiValid, tebBase](
                         cpu::CpuState64& state, cpu::Memory64& guestMemory) {
                         const auto rsp = state.registers[
                             cpu::registerIndex(cpu::Register64::rsp)];
                         abiValid = abiValid &&
                             state.registers[cpu::registerIndex(cpu::Register64::rcx)] ==
                                 imageBase &&
                             state.registers[cpu::registerIndex(cpu::Register64::rdx)] == 1U &&
                             state.registers[cpu::registerIndex(cpu::Register64::r8)] == 0U &&
                             state.gsBase == tebBase && (rsp & 0xFULL) == 0U &&
                             guestMemory.canWrite(rsp + 16U, 32U);
                         return true;
                     }), "registers an API observer for DllMain ABI");
    const std::array<runtime::GuestCodeRegion64, 2> regions{{
        {codeBase, successCode.size()}, {falseEntry, falseCode.size()}
    }};
    runtime::GuestLoadedModuleInfo64 module{};
    module.baseName = "sample.dll";
    module.imageBase = imageBase;
    module.imageSize = 0x1000U;
    module.entryPoint = codeBase;

    const auto success = runtime::executeGuestDllMain64(
        memory, tebBase, module, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(success.success && success.invoked && abiValid &&
                     !memory.canRead(stackBase, 1U),
                 "executes DllMain with process-attach ABI and releases its stack");

    module.entryPoint = falseEntry;
    const auto failed = runtime::executeGuestDllMain64(
        memory, tebBase, module, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(!failed.success && failed.failedModule == "sample.dll" &&
                     failed.error.find("FALSE") != std::string::npos &&
                     !memory.canRead(stackBase, 1U),
                 "treats a FALSE DllMain result as failure and releases its stack");

    module.entryPoint = 0U;
    const auto skipped = runtime::executeGuestDllMain64(
        memory, tebBase, module, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(skipped.success && !skipped.invoked,
                 "treats a DLL with no entry point as a successful no-op");

    module.entryPoint = imageBase + 0x800U;
    const auto invalid = runtime::executeGuestDllMain64(
        memory, tebBase, module, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(!invalid.success && !memory.canRead(stackBase, 1U),
                 "rejects entry points outside registered executable code regions");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
