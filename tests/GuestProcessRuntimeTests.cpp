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

std::vector<std::uint8_t> makeStaticTlsPE32() {
    constexpr std::size_t peOffset = 0x80U;
    constexpr std::size_t optionalOffset = peOffset + 24U;
    constexpr std::size_t sectionOffset = optionalOffset + 0xE0U;
    constexpr std::uint32_t imageBase = 0x00400000U;
    std::vector<std::uint8_t> bytes(0x800U, 0U);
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
    write16(peOffset + 6U, 3U);
    write16(peOffset + 20U, 0x00E0U);
    write16(peOffset + 22U, 0x010FU);
    write16(optionalOffset, 0x010BU);
    write32(optionalOffset + 16U, 0x1000U);
    write32(optionalOffset + 28U, imageBase);
    write32(optionalOffset + 32U, 0x1000U);
    write32(optionalOffset + 36U, 0x0200U);
    write32(optionalOffset + 56U, 0x4000U);
    write32(optionalOffset + 60U, 0x0200U);
    write32(optionalOffset + 92U, 16U);
    write32(optionalOffset + 96U + 9U * 8U, 0x2000U);
    write32(optionalOffset + 96U + 9U * 8U + 4U, 24U);

    const auto writeSection = [&](std::size_t offset,
                                  std::string_view name,
                                  std::uint32_t rva,
                                  std::uint32_t rawOffset,
                                  std::uint32_t characteristics) {
        for (std::size_t index = 0U; index < name.size(); ++index) {
            bytes[offset + index] = static_cast<std::uint8_t>(name[index]);
        }
        write32(offset + 8U, 0x0200U);
        write32(offset + 12U, rva);
        write32(offset + 16U, 0x0200U);
        write32(offset + 20U, rawOffset);
        write32(offset + 36U, characteristics);
    };
    writeSection(sectionOffset, ".text", 0x1000U, 0x0200U, 0x60000020U);
    writeSection(sectionOffset + 40U, ".rdata", 0x2000U, 0x0400U, 0x40000040U);
    writeSection(sectionOffset + 80U, ".data", 0x3000U, 0x0600U, 0xC0000040U);

    // IMAGE_TLS_DIRECTORY32: template [0x3040, 0x3044), index at 0x3050,
    // no callbacks, and four additional zero-fill bytes per thread.
    write32(0x400U, imageBase + 0x3040U);
    write32(0x404U, imageBase + 0x3044U);
    write32(0x408U, imageBase + 0x3050U);
    write32(0x40CU, 0U);
    write32(0x410U, 4U);
    write32(0x414U, 0U);
    bytes[0x640U] = 0xA1U;
    bytes[0x641U] = 0xB2U;
    bytes[0x642U] = 0xC3U;
    bytes[0x643U] = 0xD4U;

    // A minimal executable entry point, not run by this TLS setup test.
    bytes[0x200U] = 0xC3U;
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

    {
        auto executable = makeStaticTlsPE32();
        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 2U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x70000000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        GuestProcessAddressSpace32 addressSpace(addressOptions);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "loads a PE32 executable with a static TLS directory");
        ok &= expect(addressSpace.mainTlsDirectory().valid &&
                         addressSpace.mainTlsDirectory().present &&
                         addressSpace.mainTlsDirectory().tls.rawDataSize == 4U &&
                         addressSpace.mainTlsDirectory().tls.zeroFillSize == 4U,
                     "retains validated static TLS template and zero-fill metadata");

        std::vector<GuestCodeRegion32> executableRegions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U) {
                executableRegions.push_back(
                    GuestCodeRegion32{section.base, section.mappedSize});
            }
        }
        VirtualFileSystem fileSystem;
        GuestProcessRuntimeOptions32 options{};
        options.processId = 6161U;
        options.primaryThreadId = 61U;
        options.firstThreadStackBase = 0x71000000U;
        GuestProcessRuntime32 runtime(
            addressSpace.memory(), *addressSpace.primaryStack(), fileSystem,
            executableRegions, options);
        ok &= expect(runtime.initialize(),
                     "initializes the process runtime for static TLS");
        const auto dependencies = runtime.loadMainExecutableDependencies(
            addressSpace, "static-tls.exe");
        ok &= expect(dependencies.valid,
                     "initializes process environment and main executable static TLS");

        const auto& image = addressSpace.mainImage();
        const auto indexAddress =
            image.imageBase +
            addressSpace.mainTlsDirectory().tls.addressOfIndexRva;
        std::uint32_t tlsIndex = 0xFFFFFFFFU;
        ok &= expect(addressSpace.memory().read32(indexAddress, tlsIndex) &&
                         tlsIndex == 0U,
                     "writes the assigned static TLS index to AddressOfIndex");

        const auto primaryTeb =
            runtime.processEnvironment().threadTebAddress(options.primaryThreadId);
        std::uint32_t primaryArray = 0U;
        std::uint32_t primaryBlock = 0U;
        ok &= expect(primaryTeb != 0U &&
                         addressSpace.memory().read32(
                             primaryTeb +
                                 wincompat::runtime::kGuestTeb32ThreadLocalStoragePointerOffset,
                             primaryArray) &&
                         primaryArray != 0U &&
                         addressSpace.memory().read32(
                             primaryArray + tlsIndex * 4U, primaryBlock) &&
                         primaryBlock != 0U,
                     "links the primary TEB to its static TLS pointer array and block");
        std::array<std::uint8_t, 8U> primaryBytes{};
        ok &= expect(addressSpace.memory().readBytes(primaryBlock, primaryBytes) &&
                         primaryBytes == std::array<std::uint8_t, 8U>{
                             0xA1U, 0xB2U, 0xC3U, 0xD4U, 0U, 0U, 0U, 0U},
                     "copies the TLS template and zero-fills the remainder");

        std::uint32_t childHandle = 0U;
        std::uint32_t threadError = 0U;
        ok &= expect(runtime.threadScheduler().createThread(
                         image.entryPoint, 0U, childHandle, threadError),
                     "creates a child thread after static TLS registration");
        const auto childTeb =
            runtime.processEnvironment().threadTebAddress(childHandle);
        std::uint32_t childArray = 0U;
        std::uint32_t childBlock = 0U;
        ok &= expect(childTeb != 0U &&
                         addressSpace.memory().read32(
                             childTeb +
                                 wincompat::runtime::kGuestTeb32ThreadLocalStoragePointerOffset,
                             childArray) &&
                         childArray != 0U &&
                         addressSpace.memory().read32(
                             childArray + tlsIndex * 4U, childBlock) &&
                         childBlock != 0U &&
                         childBlock != primaryBlock,
                     "allocates an independent static TLS block for each new thread");
        ok &= expect(addressSpace.memory().write8(childBlock, 0x5AU) &&
                         addressSpace.memory().read8(primaryBlock, primaryBytes[0]) &&
                         primaryBytes[0] == 0xA1U,
                     "keeps child-thread static TLS writes isolated from the primary thread");
    }

    if (!ok) {
        return EXIT_FAILURE;
    }
    std::cout << "All per-process Win32 runtime tests passed.\n";
    return EXIT_SUCCESS;
}
