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

    const auto writeSection = [&bytes, &write32](
        std::size_t offset,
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

    // IMAGE_TLS_DIRECTORY32: four template bytes, index at RVA 0x3050,
    // two process TLS callbacks, and four additional zero-fill bytes per thread.
    write32(0x400U, imageBase + 0x3040U);
    write32(0x404U, imageBase + 0x3044U);
    write32(0x408U, imageBase + 0x3050U);
    write32(0x40CU, imageBase + 0x2060U);
    write32(0x410U, 4U);
    write32(0x414U, 0U);
    // Two TLS callbacks in table order, followed by the required null entry.
    write32(0x460U, imageBase + 0x1010U);
    write32(0x464U, imageBase + 0x1040U);

    bytes[0x640U] = 0xA1U;
    bytes[0x641U] = 0xB2U;
    bytes[0x642U] = 0xC3U;
    bytes[0x643U] = 0xD4U;
    bytes[0x200U] = 0xC3U;

    // Callback A records reason + 0x1000, then calls SetLastError(0x1111).
    bytes[0x210U] = 0x8BU; // mov eax, [esp+8]
    bytes[0x211U] = 0x44U;
    bytes[0x212U] = 0x24U;
    bytes[0x213U] = 0x08U;
    bytes[0x214U] = 0x05U; // add eax, 0x1000
    write32(0x215U, 0x1000U);
    bytes[0x219U] = 0xA3U; // mov [imageBase+0x3070], eax
    write32(0x21AU, imageBase + 0x3070U);
    bytes[0x21EU] = 0x68U; // push 0x1111
    write32(0x21FU, 0x1111U);
    bytes[0x223U] = 0xFFU; // call dword ptr [imageBase+0x3060]
    bytes[0x224U] = 0x15U;
    write32(0x225U, imageBase + 0x3060U);
    bytes[0x229U] = 0xC2U; // ret 12
    bytes[0x22AU] = 0x0CU;
    bytes[0x22BU] = 0x00U;

    // Callback B snapshots callback A's marker, records reason + 0x2000,
    // then calls SetLastError(0x2222). This makes table order observable.
    bytes[0x240U] = 0xA1U; // mov eax, [imageBase+0x3070]
    write32(0x241U, imageBase + 0x3070U);
    bytes[0x245U] = 0xA3U; // mov [imageBase+0x3078], eax
    write32(0x246U, imageBase + 0x3078U);
    bytes[0x24AU] = 0x8BU; // mov eax, [esp+8]
    bytes[0x24BU] = 0x44U;
    bytes[0x24CU] = 0x24U;
    bytes[0x24DU] = 0x08U;
    bytes[0x24EU] = 0x05U; // add eax, 0x2000
    write32(0x24FU, 0x2000U);
    bytes[0x253U] = 0xA3U; // mov [imageBase+0x3074], eax
    write32(0x254U, imageBase + 0x3074U);
    bytes[0x258U] = 0x68U; // push 0x2222
    write32(0x259U, 0x2222U);
    bytes[0x25DU] = 0xFFU; // call dword ptr [imageBase+0x3060]
    bytes[0x25EU] = 0x15U;
    write32(0x25FU, imageBase + 0x3060U);
    bytes[0x263U] = 0xC2U; // ret 12
    bytes[0x264U] = 0x0CU;
    bytes[0x265U] = 0x00U;
    return bytes;
}

std::vector<std::uint8_t> makeStaticTlsDllPE32() {
    auto bytes = makeStaticTlsPE32();
    constexpr std::uint32_t imageBase = 0x00600000U;
    const auto write16 = [&bytes](std::size_t offset, std::uint16_t value) {
        bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
        bytes[offset + 1U] =
            static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    };
    const auto write32 = [&bytes](std::size_t offset, std::uint32_t value) {
        for (unsigned int index = 0U; index < 4U; ++index) {
            bytes[offset + index] = static_cast<std::uint8_t>(
                (value >> (index * 8U)) & 0xFFU);
        }
    };

    // Convert the EXE fixture to a DLL with a DllMain entry point and a
    // distinct preferred image base so it can coexist with the test EXE.
    write16(0x96U, 0x210FU); // IMAGE_FILE_DLL
    write32(0xA8U, 0x1080U); // DllMain entry point
    write32(0xB4U, imageBase); // ImageBase
    write32(0x400U, imageBase + 0x3040U);
    write32(0x404U, imageBase + 0x3044U);
    write32(0x408U, imageBase + 0x3050U);
    write32(0x40CU, imageBase + 0x2060U);
    write32(0x460U, imageBase + 0x1010U);
    write32(0x464U, imageBase + 0x1030U);

    // TLS callback A and B store distinct values so the test can verify
    // attach order (A then B) and detach order (B then A).
    const std::array<std::uint8_t, 17U> tlsCallbackA{
        0x8BU, 0x44U, 0x24U, 0x08U,             // mov eax, [esp+8] (reason)
        0x05U, 0x00U, 0xA0U, 0x00U, 0x00U,     // add eax, 0xA000
        0xA3U, 0x78U, 0x30U, 0x60U, 0x00U,     // mov [imageBase+0x3078], eax
        0xC2U, 0x0CU, 0x00U                    // ret 12
    };
    const std::array<std::uint8_t, 17U> tlsCallbackB{
        0x8BU, 0x44U, 0x24U, 0x08U,             // mov eax, [esp+8] (reason)
        0x05U, 0x00U, 0xB0U, 0x00U, 0x00U,     // add eax, 0xB000
        0xA3U, 0x78U, 0x30U, 0x60U, 0x00U,     // mov [imageBase+0x3078], eax
        0xC2U, 0x0CU, 0x00U                    // ret 12
    };
    std::copy(
        tlsCallbackA.begin(), tlsCallbackA.end(), bytes.begin() + 0x210U);
    std::copy(
        tlsCallbackB.begin(), tlsCallbackB.end(), bytes.begin() + 0x230U);

    // DllMain reads TEB.ThreadLocalStoragePointer[1], records the notification
    // reason, and snapshots the last TLS callback value to verify ordering.
    const std::array<std::uint8_t, 51U> dllMainCode{
        0x64U, 0xA1U, 0x2CU, 0x00U, 0x00U, 0x00U, // mov eax, fs:[0x2C]
        0x8BU, 0x40U, 0x04U,                     // mov eax, [eax + 4]
        0x8BU, 0x00U,                            // mov eax, [eax]
        0xA3U, 0x70U, 0x30U, 0x60U, 0x00U,       // mov [imageBase+0x3070], eax
        0x8BU, 0x44U, 0x24U, 0x08U,             // mov eax, [esp+8]
        0xA3U, 0x74U, 0x30U, 0x60U, 0x00U,       // mov [imageBase+0x3074], eax
        0xA1U, 0x78U, 0x30U, 0x60U, 0x00U,       // mov eax, [imageBase+0x3078]
        0xA3U, 0x7CU, 0x30U, 0x60U, 0x00U,       // mov [imageBase+0x307C], eax
        0x8BU, 0x44U, 0x24U, 0x08U,             // mov eax, [esp+8]
        0x3DU, 0x02U, 0x00U, 0x00U, 0x00U,       // cmp eax, DLL_THREAD_ATTACH
        0x75U, 0x02U,                            // jne return
        0x31U, 0xC0U,                            // xor eax, eax (FALSE for thread attach)
        0xC2U, 0x0CU, 0x00U                      // ret 12
    };
    std::copy(
        dllMainCode.begin(), dllMainCode.end(), bytes.begin() + 0x280U);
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
                     firstRuntime.registeredApiCount() == wincompat::runtime::kProcessRuntimeApiCount32,
                 "registers every currently implemented Win32 API");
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
    wincompat::pe::ImportedSymbol rtlUnwindSymbol{};
    rtlUnwindSymbol.name = "RtlUnwind";
    ok &= expect(
        firstRuntime.apiRegistry().resolve(
            "kernel32.dll", rtlUnwindSymbol).status == ApiLookupStatus::found &&
            firstRuntime.apiRegistry().resolve(
                "kernelbase.dll", rtlUnwindSymbol).status == ApiLookupStatus::found &&
            firstRuntime.apiRegistry().resolve(
                "ntdll.dll", rtlUnwindSymbol).status == ApiLookupStatus::found,
        "publishes the guest-callable RtlUnwind export in kernel32, kernelbase, and ntdll");
    for (const auto name : representativeApis) {
        ok &= expect(hasRegisteredApi(firstRuntime, name),
                     "registers a representative API from each API family");
    }

    ok &= expect(firstRuntime.initialize() &&
                     firstRuntime.registeredApiCount() == wincompat::runtime::kProcessRuntimeApiCount32,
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
        auto executable = makeStaticTlsPE32();
        wincompat::runtime::GuestProcessAddressSpaceOptions32 addressOptions{};
        addressOptions.memoryCapacityBytes = 2U * 1024U * 1024U;
        addressOptions.primaryStackBase = 0x70000000U;
        addressOptions.primaryStackSize = 64U * 1024U;
        GuestProcessAddressSpace32 addressSpace(addressOptions);
        ok &= expect(addressSpace.loadExecutable(executable),
                     "loads a PE32 executable with static TLS metadata");
        ok &= expect(addressSpace.mainTlsDirectory().valid &&
                         addressSpace.mainTlsDirectory().present &&
                         addressSpace.mainTlsDirectory().tls.rawDataSize == 4U &&
                         addressSpace.mainTlsDirectory().tls.zeroFillSize == 4U,
                     "retains validated static TLS template and zero-fill metadata");

        std::vector<GuestCodeRegion32> executableRegions;
        for (const auto& section : addressSpace.mainImage().sections) {
            if ((section.characteristics & 0x20000000U) != 0U &&
                section.mappedSize != 0U) {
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
        const auto imports = runtime.loadMainExecutableDependencies(
            addressSpace, "static-tls.exe");
        ok &= expect(imports.valid,
                     "initializes the process environment and main EXE static TLS");

        const auto& image = addressSpace.mainImage();
        wincompat::pe::ImportedSymbol setLastErrorSymbol{};
        setLastErrorSymbol.name = "SetLastError";
        const auto setLastError = runtime.apiRegistry().resolve(
            "kernel32.dll", setLastErrorSymbol);
        ok &= expect(
            setLastError.status == ApiLookupStatus::found &&
                runtime.dispatcher().hasHandler(setLastError.guestAddress) &&
                addressSpace.memory().write32(
                    image.imageBase + 0x3060U, setLastError.guestAddress),
            "prepares a SetLastError import target for TLS callback execution");
        ok &= expect(
            addressSpace.mainTlsDirectory().tls.callbackRvas.size() == 2U,
            "parses the main EXE TLS callback array in table order");
        const auto mainExecution = runtime.runMainExecutable(addressSpace, 1000U);
        ok &= expect(
            mainExecution.completed() &&
                runtime.environment().lastError() == 0x2222U,
            "runs TLS process-attach callbacks before the main entry point");
        std::uint32_t mainTlsCallbackA = 0U;
        std::uint32_t mainTlsCallbackB = 0U;
        std::uint32_t mainTlsCallbackSnapshot = 0U;
        ok &= expect(
            addressSpace.memory().read32(
                image.imageBase + 0x3070U, mainTlsCallbackA) &&
                mainTlsCallbackA == 0x1001U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3074U, mainTlsCallbackB) &&
                mainTlsCallbackB == 0x2001U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3078U, mainTlsCallbackSnapshot) &&
                mainTlsCallbackSnapshot == 0x1001U,
            "runs main EXE process-attach callbacks in TLS-array order");

        const auto indexAddress =
            image.imageBase +
            addressSpace.mainTlsDirectory().tls.addressOfIndexRva;
        std::uint32_t tlsIndex = 0xFFFFFFFFU;
        ok &= expect(addressSpace.memory().read32(indexAddress, tlsIndex) &&
                         tlsIndex == 0U,
                     "publishes the assigned static TLS index in the image");

        const auto readThreadTls = [&](
            std::uint32_t threadId,
            std::uint32_t& tlsArray,
            std::uint32_t& tlsBlock) {
            const auto teb =
                runtime.processEnvironment().threadTebAddress(threadId);
            return teb != 0U &&
                addressSpace.memory().read32(
                    teb +
                        wincompat::runtime::kGuestTeb32ThreadLocalStoragePointerOffset,
                    tlsArray) &&
                tlsArray != 0U &&
                addressSpace.memory().read32(
                    tlsArray + tlsIndex * 4U, tlsBlock) &&
                tlsBlock != 0U;
        };

        std::uint32_t primaryArray = 0U;
        std::uint32_t primaryBlock = 0U;
        ok &= expect(readThreadTls(options.primaryThreadId,
                                  primaryArray, primaryBlock),
                     "links the primary TEB to its static TLS array and block");
        std::array<std::uint8_t, 8U> primaryBytes{};
        ok &= expect(addressSpace.memory().readBytes(primaryBlock, primaryBytes) &&
                         primaryBytes == std::array<std::uint8_t, 8U>{
                             0xA1U, 0xB2U, 0xC3U, 0xD4U, 0U, 0U, 0U, 0U},
                     "copies the TLS template and zero-fills each block");

        std::uint32_t childHandle = 0U;
        std::uint32_t threadError = 0U;
        ok &= expect(runtime.threadScheduler().createThread(
                         image.entryPoint, 0U, childHandle, threadError),
                     "creates a child thread after static TLS registration");
        std::uint32_t childArray = 0U;
        std::uint32_t childBlock = 0U;
        ok &= expect(readThreadTls(childHandle, childArray, childBlock) &&
                         childBlock != primaryBlock,
                     "allocates an independent static TLS block for a new thread");
        ok &= expect(
            addressSpace.memory().read32(
                image.imageBase + 0x3070U, mainTlsCallbackA) &&
                mainTlsCallbackA == 0x1002U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3074U, mainTlsCallbackB) &&
                mainTlsCallbackB == 0x2002U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3078U, mainTlsCallbackSnapshot) &&
                mainTlsCallbackSnapshot == 0x1002U,
            "runs main EXE TLS THREAD_ATTACH callbacks on the new thread");
        std::uint32_t busyReleaseError = 0U;
        ok &= expect(
            !runtime.releaseMainExecutableDependencies(
                addressSpace, busyReleaseError) &&
                busyReleaseError == 170U,
            "prevents main EXE unload while a TLS-attached child thread is active");
        std::uint8_t primaryFirstByte = 0U;
        ok &= expect(addressSpace.memory().write8(childBlock, 0x5AU) &&
                         addressSpace.memory().read8(
                             primaryBlock, primaryFirstByte) &&
                         primaryFirstByte == 0xA1U,
                     "isolates static TLS writes between guest threads");

        auto dllImage = makeStaticTlsDllPE32();
        std::uint32_t dllFileHandle = 0U;
        std::uint32_t dllError = 0U;
        std::uint32_t dllBytesWritten = 0U;
        ok &= expect(fileSystem.createFile(
                         "C:\\Apps\\StaticTls.dll",
                         wincompat::runtime::kGenericRead |
                             wincompat::runtime::kGenericWrite,
                         wincompat::runtime::kCreateAlways,
                         dllFileHandle, dllError),
                     "creates a virtual DLL with static TLS");
        ok &= expect(fileSystem.writeFile(
                         dllFileHandle, dllImage, dllBytesWritten, dllError) &&
                         dllBytesWritten == dllImage.size() &&
                         fileSystem.closeHandle(dllFileHandle, dllError),
                     "stores the static TLS DLL in the virtual filesystem");

        std::uint32_t dllModuleHandle = 0U;
        ok &= expect(runtime.moduleManager().loadLibrary(
                         "C:\\Apps\\StaticTls.dll",
                         dllModuleHandle, dllError),
                     "loads a DLL with static TLS into the process");
        std::uint32_t dllTlsIndex = 0xFFFFFFFFU;
        ok &= expect(
            dllModuleHandle == 0x00600000U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x3050U, dllTlsIndex) &&
                dllTlsIndex == 1U,
            "publishes a distinct static TLS index for the loaded DLL");
        std::uint32_t dllMainTlsValue = 0U;
        std::uint32_t dllMainReason = 0xFFFFFFFFU;
        std::uint32_t dllCallbackMarker = 0U;
        std::uint32_t dllMainObservedCallbackMarker = 0U;
        ok &= expect(
            addressSpace.memory().read32(
                dllModuleHandle + 0x3070U, dllMainTlsValue) &&
                dllMainTlsValue == 0xD4C3B2A1U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x3074U, dllMainReason) &&
                dllMainReason == 1U,
            "runs DllMain process attach with the active TEB and initialized DLL static TLS");
        ok &= expect(
            addressSpace.memory().read32(
                dllModuleHandle + 0x3078U, dllCallbackMarker) &&
                dllCallbackMarker == 0xB001U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x307CU,
                    dllMainObservedCallbackMarker) &&
                dllMainObservedCallbackMarker == 0xB001U,
            "runs DLL TLS process-attach callbacks in array order before DllMain");

        std::uint32_t primaryDllBlock = 0U;
        std::uint32_t childDllBlock = 0U;
        ok &= expect(
            addressSpace.memory().read32(
                primaryArray + dllTlsIndex * 4U, primaryDllBlock) &&
                addressSpace.memory().read32(
                    childArray + dllTlsIndex * 4U, childDllBlock) &&
                primaryDllBlock != 0U && childDllBlock != 0U &&
                primaryDllBlock != childDllBlock,
            "allocates DLL TLS blocks for every existing guest thread");
        std::array<std::uint8_t, 8U> primaryDllBytes{};
        std::array<std::uint8_t, 8U> childDllBytes{};
        const std::array<std::uint8_t, 8U> expectedDllBytes{
            0xA1U, 0xB2U, 0xC3U, 0xD4U, 0U, 0U, 0U, 0U
        };
        ok &= expect(
            addressSpace.memory().readBytes(primaryDllBlock, primaryDllBytes) &&
                addressSpace.memory().readBytes(childDllBlock, childDllBytes) &&
                primaryDllBytes == expectedDllBytes &&
                childDllBytes == expectedDllBytes,
            "copies the DLL TLS template and zero-fill into both thread blocks");

        ok &= expect(
            runtime.processEnvironment().threadTebAddress(childHandle) != 0U,
            "keeps the child TEB alive while its thread is running");
        const auto childStep = runtime.threadScheduler().runNextQuantum(100U);
        ok &= expect(
            childStep.ranThread && childStep.threadId == childHandle &&
                childStep.state ==
                    wincompat::runtime::GuestThreadState32::terminated,
            "runs the child thread to termination");
        ok &= expect(
            runtime.processEnvironment().threadTebAddress(childHandle) == 0U &&
                !addressSpace.memory().canRead(childBlock, 1U) &&
                !addressSpace.memory().canRead(childDllBlock, 1U),
            "releases the child TEB and all main/DLL static TLS blocks on thread exit");
        ok &= expect(
            addressSpace.memory().read32(
                image.imageBase + 0x3070U, mainTlsCallbackA) &&
                mainTlsCallbackA == 0x1003U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3074U, mainTlsCallbackB) &&
                mainTlsCallbackB == 0x2003U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3078U, mainTlsCallbackSnapshot) &&
                mainTlsCallbackSnapshot == 0x1003U,
            "runs main EXE TLS THREAD_DETACH callbacks in TLS-array order");
        ok &= expect(
            addressSpace.memory().read32(
                dllModuleHandle + 0x3074U, dllMainReason) &&
                dllMainReason == 3U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x3078U, dllCallbackMarker) &&
                dllCallbackMarker == 0xB003U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x307CU,
                    dllMainObservedCallbackMarker) &&
                dllMainObservedCallbackMarker == 0xB001U,
            "sends DLL_THREAD_DETACH to a pre-existing thread without a retroactive THREAD_ATTACH");

        std::uint32_t lateThreadHandle = 0U;
        std::uint32_t lateThreadError = 0U;
        ok &= expect(runtime.threadScheduler().createThread(
                         image.entryPoint, 0U,
                         lateThreadHandle, lateThreadError),
                     "creates a new thread after the TLS DLL is loaded");
        std::uint32_t lateThreadTeb =
            runtime.processEnvironment().threadTebAddress(lateThreadHandle);
        std::uint32_t lateThreadTlsArray = 0U;
        std::uint32_t lateThreadDllBlock = 0U;
        ok &= expect(
            lateThreadTeb != 0U &&
                addressSpace.memory().read32(
                    lateThreadTeb +
                        wincompat::runtime::kGuestTeb32ThreadLocalStoragePointerOffset,
                    lateThreadTlsArray) &&
                lateThreadTlsArray != 0U &&
                addressSpace.memory().read32(
                    lateThreadTlsArray + dllTlsIndex * 4U,
                    lateThreadDllBlock) &&
                lateThreadDllBlock != 0U,
            "creates a new thread with the already-loaded DLL TLS block");
        std::array<std::uint8_t, 8U> lateThreadDllBytes{};
        ok &= expect(
            addressSpace.memory().readBytes(
                lateThreadDllBlock, lateThreadDllBytes) &&
                lateThreadDllBytes == expectedDllBytes,
            "initializes a late-created thread's DLL TLS template and zero-fill");
        ok &= expect(
            addressSpace.memory().read32(
                dllModuleHandle + 0x3074U, dllMainReason) &&
                dllMainReason == 2U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x3078U, dllCallbackMarker) &&
                dllCallbackMarker == 0xB002U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x307CU,
                    dllMainObservedCallbackMarker) &&
                dllMainObservedCallbackMarker == 0xB002U,
            "runs DLL_THREAD_ATTACH callbacks before DllMain on the new thread");
        ok &= expect(
            addressSpace.memory().read32(
                image.imageBase + 0x3070U, mainTlsCallbackA) &&
                mainTlsCallbackA == 0x1002U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3074U, mainTlsCallbackB) &&
                mainTlsCallbackB == 0x2002U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3078U, mainTlsCallbackSnapshot) &&
                mainTlsCallbackSnapshot == 0x1002U,
            "runs main EXE TLS THREAD_ATTACH callbacks alongside DLL notifications");

        ok &= expect(
            runtime.threadScheduler().closeThread(
                lateThreadHandle, lateThreadError),
            "closes the late-created thread handle before execution completes");
        const auto lateThreadStep =
            runtime.threadScheduler().runNextQuantum(100U);
        ok &= expect(
            lateThreadStep.ranThread &&
                lateThreadStep.threadId == lateThreadHandle &&
                lateThreadStep.state ==
                    wincompat::runtime::GuestThreadState32::terminated,
            "runs the late-created thread to termination after its handle closes");
        ok &= expect(
            addressSpace.memory().read32(
                dllModuleHandle + 0x3074U, dllMainReason) &&
                dllMainReason == 3U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x3078U, dllCallbackMarker) &&
                dllCallbackMarker == 0xB003U &&
                addressSpace.memory().read32(
                    dllModuleHandle + 0x307CU,
                    dllMainObservedCallbackMarker) &&
                dllMainObservedCallbackMarker == 0xB002U &&
                !addressSpace.memory().canRead(lateThreadDllBlock, 1U),
            "runs DllMain detach before TLS callbacks in table order and then frees the thread TLS block");
        ok &= expect(
            addressSpace.memory().read32(
                image.imageBase + 0x3070U, mainTlsCallbackA) &&
                mainTlsCallbackA == 0x1003U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3074U, mainTlsCallbackB) &&
                mainTlsCallbackB == 0x2003U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3078U, mainTlsCallbackSnapshot) &&
                mainTlsCallbackSnapshot == 0x1003U,
            "runs main EXE TLS THREAD_DETACH callbacks before releasing the thread TEB");

        std::uint32_t dllSlotAfterUnload = 0xFFFFFFFFU;
        ok &= expect(
            runtime.moduleManager().freeLibrary(dllModuleHandle, dllError) &&
                dllError == 0U &&
                addressSpace.memory().read32(
                    primaryArray + dllTlsIndex * 4U, dllSlotAfterUnload) &&
                dllSlotAfterUnload == 0U &&
                !addressSpace.memory().canRead(primaryDllBlock, 1U),
            "frees DLL TLS blocks and clears the TEB slot when unloading the DLL");

        std::uint32_t releaseError = 0U;
        ok &= expect(
            runtime.releaseMainExecutableDependencies(
                addressSpace, releaseError) &&
                releaseError == 0U &&
                runtime.environment().lastError() == 0x2222U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3070U, mainTlsCallbackA) &&
                mainTlsCallbackA == 0x1000U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3074U, mainTlsCallbackB) &&
                mainTlsCallbackB == 0x2000U &&
                addressSpace.memory().read32(
                    image.imageBase + 0x3078U, mainTlsCallbackSnapshot) &&
                mainTlsCallbackSnapshot == 0x1000U,
            "runs TLS process-detach callbacks in table order before unload");
        std::uint32_t releasedTlsIndex = 0xFFFFFFFFU;
        ok &= expect(
            addressSpace.memory().read32(indexAddress, releasedTlsIndex) &&
                releasedTlsIndex == 0U,
            "clears the main EXE static TLS index after process detach");
    }

    if (!ok) {
        return EXIT_FAILURE;
    }
    std::cout << "All per-process Win32 runtime tests passed.\n";
    return EXIT_SUCCESS;
}
