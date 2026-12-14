#include "wincompat/runtime/GuestDllInitialization64.hpp"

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
    constexpr std::uint64_t firstImage = 0x0000000140000000ULL;
    constexpr std::uint64_t secondImage = 0x0000000142000000ULL;
    constexpr std::uint64_t firstEntry = firstImage + 0x1000U;
    constexpr std::uint64_t secondEntry = secondImage + 0x1000U;
    constexpr std::uint64_t apiThunk = 0x0000000143000000ULL;
    constexpr std::uint64_t tebBase = 0x000000007C000000ULL;
    constexpr std::uint64_t stackBase = 0x000000007D000000ULL;
    constexpr std::uint64_t exitAddress = 0x000000007E000000ULL;

    cpu::Memory64 memory(0x10000U);
    ok &= expect(memory.map(firstImage, 0x1000U, {true, false, false}) &&
                     memory.map(secondImage, 0x1000U, {true, false, false}) &&
                     memory.map(firstEntry, 0x100U, {true, true, true}) &&
                     memory.map(secondEntry, 0x100U, {true, true, true}) &&
                     memory.map(apiThunk, 0x10U, {true, false, true}) &&
                     memory.map(tebBase, 0x1000U, {true, true, false}),
                 "maps two DLL images, entry points, TEB, and API thunk");

    const auto makeCode = [](std::uint64_t entry) {
        const auto next = entry + 5U;
        const auto displacement = static_cast<std::int32_t>(
            static_cast<std::int64_t>(apiThunk) -
            static_cast<std::int64_t>(next));
        const auto raw = static_cast<std::uint32_t>(displacement);
        return std::array<std::uint8_t, 11>{
            0xE8U,
            static_cast<std::uint8_t>(raw & 0xFFU),
            static_cast<std::uint8_t>((raw >> 8U) & 0xFFU),
            static_cast<std::uint8_t>((raw >> 16U) & 0xFFU),
            static_cast<std::uint8_t>((raw >> 24U) & 0xFFU),
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0xC3U
        };
    };
    const auto firstCode = makeCode(firstEntry);
    const auto secondCode = makeCode(secondEntry);
    ok &= expect(memory.writeBytes(firstEntry, firstCode) &&
                     memory.writeBytes(secondEntry, secondCode) &&
                     memory.protect(firstEntry, 0x100U, {true, false, true}) &&
                     memory.protect(secondEntry, 0x100U, {true, false, true}),
                 "installs two executable DllMain fixtures");

    std::vector<std::uint64_t> initializedImages;
    bool reentrantRejected = false;
    runtime::GuestDllInitialization64 coordinator;
    runtime::GuestApiDispatcher64 dispatcher;
    const std::array<runtime::GuestLoadedModuleInfo64, 2> modules{{
        {"dependency.dll", "dependency.dll", firstImage, firstEntry, 0x2000U},
        {"importer.dll", "importer.dll", secondImage, secondEntry, 0x2000U}
    }};
    const std::array<runtime::GuestCodeRegion64, 2> regions{{
        {firstEntry, firstCode.size()}, {secondEntry, secondCode.size()}
    }};
    ok &= expect(dispatcher.registerHandler(
                     apiThunk, [&](
                         cpu::CpuState64& state, cpu::Memory64&) {
                         initializedImages.push_back(state.registers[
                             cpu::registerIndex(cpu::Register64::rcx)]);
                         if (initializedImages.size() == 1U &&
                             coordinator.state() ==
                                 runtime::GuestDllInitializationState64::initializing) {
                             const auto nested = coordinator.initializeProcessAttach(
                                 memory, modules, tebBase, 0U, {},
                                 regions, dispatcher, stackBase, 0x1000U,
                                 exitAddress);
                             reentrantRejected = !nested.success &&
                                 coordinator.state() ==
                                     runtime::GuestDllInitializationState64::initializing;
                         }
                         return true;
                     }), "registers an observer for DllMain execution order");

    const auto result = coordinator.initializeProcessAttach(
        memory, modules, tebBase, 0U, {}, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(result.success && result.modulesInitialized == 2U &&
                     result.callbacksExecuted == 0U,
                 "initializes the complete dependency-first module snapshot");
    ok &= expect(initializedImages.size() == 2U &&
                     initializedImages[0U] == firstImage &&
                     initializedImages[1U] == secondImage,
                 "runs dependency DllMain before importer DllMain");
    ok &= expect(reentrantRejected &&
                     coordinator.state() ==
                         runtime::GuestDllInitializationState64::initialized,
                 "rejects re-entrant initialization while the outer pass continues");

    const auto repeated = coordinator.initializeProcessAttach(
        memory, modules, tebBase, 0U, {}, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(!repeated.success &&
                     initializedImages.size() == 2U &&
                     repeated.error.find("already completed") != std::string::npos,
                 "prevents duplicate process-attach notifications");

    const std::array<std::uint8_t, 6> falseCode{
        0xB8U, 0x00U, 0x00U, 0x00U, 0x00U, 0xC3U
    };
    ok &= expect(memory.protect(secondEntry, 0x100U, {true, true, true}) &&
                     memory.writeBytes(secondEntry, falseCode) &&
                     memory.protect(secondEntry, 0x100U, {true, false, true}),
                 "installs a FALSE-returning importer DllMain fixture");
    runtime::GuestDllInitialization64 failedCoordinator;
    initializedImages.clear();
    const auto failed = failedCoordinator.initializeProcessAttach(
        memory, modules, tebBase, 0U, {}, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(!failed.success && failed.modulesInitialized == 1U &&
                     failed.failedModule == "importer.dll" &&
                     failedCoordinator.state() ==
                         runtime::GuestDllInitializationState64::failed,
                 "latches partial initialization failure and reports prior progress");
    const auto failedRetry = failedCoordinator.initializeProcessAttach(
        memory, modules, tebBase, 0U, {}, regions, dispatcher,
        stackBase, 0x1000U, exitAddress);
    ok &= expect(!failedRetry.success && initializedImages.size() == 1U &&
                     failedRetry.error.find("previously failed") != std::string::npos,
                 "does not retry guest initialization after partial failure");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
