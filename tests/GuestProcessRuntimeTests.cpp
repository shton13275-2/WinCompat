#include "wincompat/runtime/GuestProcessRuntime.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::cpu::Stack32;
using wincompat::runtime::ApiLookupStatus;
using wincompat::runtime::GuestCodeRegion32;
using wincompat::runtime::GuestProcessAddressSpace32;
using wincompat::runtime::GuestProcessRuntime32;
using wincompat::runtime::GuestProcessRuntimeOptions32;
using wincompat::runtime::VirtualFileSystem;

std::vector<std::uint8_t> makeEntryPointPE32() {
    constexpr std::size_t peOffset = 0x80U;
    constexpr std::size_t optionalOffset = peOffset + 24U;
    constexpr std::size_t sectionOffset = optionalOffset + 0xE0U;
    std::vector<std::uint8_t> bytes(0x400U, 0U);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    const auto write16 = [&bytes](std::size_t offset, std::uint16_t value) {
        bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
        bytes[offset + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    };
    const auto write32 = [&bytes](std::size_t offset, std::uint32_t value) {
        for (unsigned int index = 0U; index < 4U; ++index) {
            bytes[offset + index] = static_cast<std::uint8_t>(
                (value >> (index * 8U)) & 0xFFU);
        }
    };

    write32(0x3CU, static_cast<std::uint32_t>(peOffset));
    bytes[peOffset] = 'P';
    bytes[peOffset + 1U] = 'E';
    write16(peOffset + 4U, 0x014CU);
    write16(peOffset + 6U, 1U);
    write16(peOffset + 20U, 0x00E0U);
    write16(peOffset + 22U, 0x010FU);
    write16(optionalOffset, 0x010BU);
    write32(optionalOffset + 16U, 0x1000U);
    write32(optionalOffset + 28U, 0x00400000U);
    write32(optionalOffset + 32U, 0x1000U);
    write32(optionalOffset + 36U, 0x0200U);
    write32(optionalOffset + 56U, 0x2000U);
    write32(optionalOffset + 60U, 0x0200U);

    const std::string sectionName = ".text";
    for (std::size_t index = 0U; index < sectionName.size(); ++index) {
        bytes[sectionOffset + index] =
            static_cast<std::uint8_t>(sectionName[index]);
    }
    write32(sectionOffset + 8U, 0x0200U);
    write32(sectionOffset + 12U, 0x1000U);
    write32(sectionOffset + 16U, 0x0200U);
    write32(sectionOffset + 20U, 0x0200U);
    write32(sectionOffset + 36U, 0x60000020U);

    // mov eax, 42; mov ecx, fs:[0x34]; ret
    const std::array<std::uint8_t, 13> code{
        0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U,
        0x64U, 0x8BU, 0x0DU, 0x34U, 0x00U, 0x00U, 0x00U,
        0xC3U
    };
    std::copy(code.begin(), code.end(), bytes.begin() + 0x200U);
    return bytes;
}

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

bool installCode(Memory32& memory, std::uint32_t base) {
    constexpr std::array<std::uint8_t, 7> code{
        0xFFU, 0x15U, 0x00U, 0x30U, 0x00U, 0x00U, // call [0x3000]
        0x90U                                      // nop
    };
    if (!memory.map(0x3000U, 4U, MemoryPermissions{true, true, false}) ||
        !memory.map(
            base, static_cast<std::uint32_t>(code.size()),
            MemoryPermissions{true, true, false}) ||
        !memory.writeBytes(base, code)) {
        return false;
    }
    return memory.protect(
        base, static_cast<std::uint32_t>(code.size()),
        MemoryPermissions{true, false, true});
}

bool hasRegisteredApi(
    const GuestProcessRuntime32& runtime,
    std::string_view name) {
    wincompat::pe::ImportedSymbol symbol{};
    symbol.name = std::string(name);
    const auto resolution =
        runtime.apiRegistry().resolve("kernel32.dll", symbol);
    return resolution.status == ApiLookupStatus::found &&
        runtime.dispatcher().hasHandler(resolution.guestAddress);
}

} // namespace

int main() {
    bool ok = true;

    Memory32 firstMemory(1024U * 1024U);
    Stack32 firstStack(firstMemory, 0x20000U, 0x10000U);
    VirtualFileSystem firstFileSystem;
    constexpr std::uint32_t firstCodeBase = 0x4000U;
    const GuestCodeRegion32 firstCodeRegion{firstCodeBase, 7U};
    ok &= expect(installCode(firstMemory, firstCodeBase),
                 "maps executable code for the first process");
    ok &= expect(firstStack.valid() && firstStack.usesMemory(firstMemory),
                 "creates the first process primary stack");

    GuestProcessRuntimeOptions32 firstOptions{};
    firstOptions.processId = 4242U;
    firstOptions.primaryThreadId = 77U;
    firstOptions.firstApiThunkBase = 0x6F000000U;
    GuestProcessRuntime32 firstRuntime(
        firstMemory, firstStack, firstFileSystem,
        std::span<const GuestCodeRegion32>(&firstCodeRegion, 1U),
        firstOptions);

    ok &= expect(firstRuntime.initialize(),
                 "installs the complete Win32 API runtime");
    ok &= expect(firstRuntime.initialized(),
                 "marks the process runtime initialized");
    ok &= expect(firstRuntime.registeredApiCount() ==
                     wincompat::runtime::kProcessRuntimeApiCount32 &&
                     firstRuntime.registeredApiCount() == 99U,
                 "registers all 99 currently implemented Win32 APIs");
    ok &= expect(firstRuntime.threadScheduler().valid(),
                 "creates a process-local child-thread scheduler");
    ok &= expect(firstRuntime.moduleManager().loadedModuleCount() == 0U,
                 "starts with an empty process-local module table");
    ok &= expect(firstRuntime.environment().processId() == 4242U &&
                     firstRuntime.environment().threadId() == 77U,
                 "initializes the process and primary-thread identity");

    constexpr std::array<std::string_view, 7> representativeApis{
        "GetLastError", "VirtualAlloc", "CreateEventA",
        "GetCurrentProcess", "CreateFileA", "LoadLibraryA", "CreateThread"
    };
    for (const auto name : representativeApis) {
        ok &= expect(hasRegisteredApi(firstRuntime, name),
                     "registers a representative API from each API family");
    }

    ok &= expect(firstRuntime.initialize() &&
                     firstRuntime.registeredApiCount() == 99U,
                 "makes successful initialization idempotent");
    firstRuntime.environment().setLastError(1234U);
    ok &= expect(firstRuntime.environment().lastError() == 1234U,
                 "keeps last-error state in the process runtime");

    wincompat::pe::ImportedSymbol setLastErrorSymbol{};
    setLastErrorSymbol.name = "SetLastError";
    const auto setLastError = firstRuntime.apiRegistry().resolve(
        "kernel32.dll", setLastErrorSymbol);
    ok &= expect(setLastError.status == ApiLookupStatus::found &&
                     firstMemory.write32(0x3000U, setLastError.guestAddress) &&
                     firstStack.setStackPointer(0x30000U) &&
                     firstStack.push32(5678U),
                 "prepares a guest call to the process SetLastError thunk");
    const auto setErrorExecution = wincompat::runtime::run32WithApiDispatch(
        firstMemory, firstStack, firstCodeBase, 7U, {},
        firstRuntime.dispatcher());
    ok &= expect(setErrorExecution.completed() &&
                     firstRuntime.environment().lastError() == 5678U,
                 "dispatches SetLastError into this process environment");

    wincompat::pe::ImportedSymbol getLastErrorSymbol{};
    getLastErrorSymbol.name = "GetLastError";
    const auto getLastError = firstRuntime.apiRegistry().resolve(
        "kernel32.dll", getLastErrorSymbol);
    ok &= expect(getLastError.status == ApiLookupStatus::found &&
                     firstMemory.write32(0x3000U, getLastError.guestAddress) &&
                     firstStack.setStackPointer(0x30000U),
                 "prepares a guest call to the process GetLastError thunk");
    const auto getErrorExecution = wincompat::runtime::run32WithApiDispatch(
        firstMemory, firstStack, firstCodeBase, 7U, {},
        firstRuntime.dispatcher());
    ok &= expect(getErrorExecution.completed() &&
                     getErrorExecution.state.registers[
                         static_cast<std::size_t>(
                             wincompat::cpu::Register32::eax)] == 5678U,
                 "returns the process-local last-error value through the dispatcher");

    Memory32 secondMemory(1024U * 1024U);
    Stack32 secondStack(secondMemory, 0x20000U, 0x10000U);
    VirtualFileSystem secondFileSystem;
    constexpr std::uint32_t secondCodeBase = 0x4000U;
    const GuestCodeRegion32 secondCodeRegion{secondCodeBase, 7U};
    ok &= expect(installCode(secondMemory, secondCodeBase),
                 "maps executable code for the second process");

    GuestProcessRuntimeOptions32 secondOptions{};
    secondOptions.processId = 9001U;
    secondOptions.primaryThreadId = 91U;
    secondOptions.firstApiThunkBase = 0x6F000000U;
    GuestProcessRuntime32 secondRuntime(
        secondMemory, secondStack, secondFileSystem,
        std::span<const GuestCodeRegion32>(&secondCodeRegion, 1U),
        secondOptions);

    ok &= expect(secondRuntime.initialize(),
                 "initializes another process with the same guest thunk addresses");
    secondRuntime.environment().setLastError(4321U);
    ok &= expect(firstRuntime.environment().processId() == 4242U &&
                     secondRuntime.environment().processId() == 9001U &&
                     firstRuntime.environment().lastError() == 5678U &&
                     secondRuntime.environment().lastError() == 4321U,
                 "isolates process IDs and last-error state between runtimes");
    ok &= expect(firstRuntime.apiRegistry().resolve(
                     "kernel32.dll",
                     wincompat::pe::ImportedSymbol{.name = "CreateThread"})
                         .guestAddress ==
                     secondRuntime.apiRegistry().resolve(
                         "kernel32.dll",
                         wincompat::pe::ImportedSymbol{.name = "CreateThread"})
                         .guestAddress,
                 "allows identical guest thunk addresses in separate processes");

    Memory32 invalidMemory(1024U * 1024U);
    Stack32 invalidStack(invalidMemory, 0x20000U, 0x10000U);
    VirtualFileSystem invalidFileSystem;
    const GuestCodeRegion32 invalidRegion{0x5000U, 0x100U};
    GuestProcessRuntime32 invalidRuntime(
        invalidMemory, invalidStack, invalidFileSystem,
        std::span<const GuestCodeRegion32>(&invalidRegion, 1U));
    ok &= expect(!invalidRuntime.initialize() &&
                     !invalidRuntime.initializationError().empty() &&
                     invalidRuntime.registeredApiCount() == 0U,
                 "rejects invalid executable regions before installing APIs");


    {
        auto executable = makeEntryPointPE32();
        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 2U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x70000000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        GuestProcessAddressSpace32 addressSpace(addressOptions);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "loads a PE32 image for main-entry execution");

        const auto& image = addressSpace.mainImage();
        std::vector<GuestCodeRegion32> executableRegions;
        for (const auto& section : image.sections) {
            if ((section.characteristics & 0x20000000U) != 0U) {
                executableRegions.push_back(
                    GuestCodeRegion32{section.base, section.mappedSize});
            }
        }
        VirtualFileSystem fileSystem;
        GuestProcessRuntimeOptions32 options{};
        options.processId = 5150U;
        options.primaryThreadId = 52U;
        options.firstThreadStackBase = 0x71000000U;
        GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            executableRegions, options);
        ok &= expect(runtime.initialize(),
                     "initializes the process runtime for main-entry execution");
        const auto dependencies = runtime.loadMainExecutableDependencies(
            addressSpace, "sample.exe");
        ok &= expect(dependencies.valid,
                     "binds imports and initializes the guest process environment");
        const auto execution = runtime.runMainExecutable(addressSpace, 32U);
        ok &= expect(execution.completed() &&
                         execution.returnedFromEntryPoint &&
                         !execution.processTerminated,
                     "runs the main EXE entry point until its return sentinel");
        ok &= expect(execution.exitCode == 42U,
                     "reports the main entry point's EAX return value");
        ok &= expect(
            execution.execution.state.registers[
                static_cast<std::size_t>(wincompat::cpu::Register32::ecx)] == 0U,
            "initializes the primary thread FS base to its guest TEB");
        const auto secondRun = runtime.runMainExecutable(addressSpace, 32U);
        ok &= expect(secondRun.execution.reason ==
                         wincompat::cpu::StopReason::invalidState,
                     "prevents rerunning the process entry point");
    }

    if (!ok) {
        return EXIT_FAILURE;
    }
    std::cout << "All per-process Win32 runtime tests passed.\n";
    return EXIT_SUCCESS;
}
