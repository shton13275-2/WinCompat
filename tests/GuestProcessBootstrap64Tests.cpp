#include "wincompat/runtime/GuestProcessBootstrap64.hpp"
#include "wincompat/runtime/GuestProcessEnvironment64.hpp"
#include "wincompat/runtime/GuestModuleManager64.hpp"
#include "wincompat/runtime/Win32Api64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kOptionalOffset = 0x98U;
constexpr std::size_t kSectionOffset = kOptionalOffset + 0xF0U;
constexpr std::uint64_t kImageBase = 0x0000000140000000ULL;

void writeU16(std::vector<std::uint8_t>& bytes,
              std::size_t offset, std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value);
    bytes[offset + 1U] = static_cast<std::uint8_t>(value >> 8U);
}

void writeU32(std::vector<std::uint8_t>& bytes,
              std::size_t offset, std::uint32_t value) {
    for (unsigned int index = 0U; index < 4U; ++index) {
        bytes[offset + index] =
            static_cast<std::uint8_t>(value >> (index * 8U));
    }
}

void writeU64(std::vector<std::uint8_t>& bytes,
              std::size_t offset, std::uint64_t value) {
    for (unsigned int index = 0U; index < 8U; ++index) {
        bytes[offset + index] =
            static_cast<std::uint8_t>(value >> (index * 8U));
    }
}

std::vector<std::uint8_t> makeExe(bool dll = false, bool withImport = false) {
    std::vector<std::uint8_t> bytes(0x400U, 0U);
    bytes[0U] = 'M';
    bytes[1U] = 'Z';
    writeU32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    writeU16(bytes, kPeOffset + 4U, 0x8664U);
    writeU16(bytes, kPeOffset + 6U, 1U);
    writeU16(bytes, kPeOffset + 20U, 0xF0U);
    writeU16(bytes, kPeOffset + 22U,
             static_cast<std::uint16_t>(0x0022U | (dll ? 0x2000U : 0U)));
    writeU16(bytes, kOptionalOffset, 0x020BU);
    writeU32(bytes, kOptionalOffset + 16U, 0x1000U);
    writeU64(bytes, kOptionalOffset + 24U, kImageBase);
    writeU32(bytes, kOptionalOffset + 32U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 36U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 56U, 0x2000U);
    writeU32(bytes, kOptionalOffset + 60U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 108U, 16U);
    if (withImport) {
        // A non-empty import directory at RVA 0x1100.
        writeU32(bytes, kOptionalOffset + 112U + 8U, 0x1100U);
        writeU32(bytes, kOptionalOffset + 112U + 12U, 40U);
    }

    const std::string sectionName = ".text";
    for (std::size_t index = 0U; index < sectionName.size(); ++index) {
        bytes[kSectionOffset + index] =
            static_cast<std::uint8_t>(sectionName[index]);
    }
    writeU32(bytes, kSectionOffset + 8U, 0x0200U);
    writeU32(bytes, kSectionOffset + 12U, 0x1000U);
    writeU32(bytes, kSectionOffset + 16U, 0x0200U);
    writeU32(bytes, kSectionOffset + 20U, 0x0200U);
    writeU32(bytes, kSectionOffset + 36U, 0x60000020U);
    bytes[0x200U] = 0xC3U;
    if (withImport) {
        // A null-terminated descriptor followed by a terminator.
        writeU32(bytes, 0x300U, 0x1140U);
        writeU32(bytes, 0x30CU, 0x1180U);
        writeU32(bytes, 0x310U, 0x1160U);
        writeU64(bytes, 0x340U, 0U);
        writeU64(bytes, 0x360U, 0U);
        bytes[0x380U] = 'x';
        bytes[0x381U] = '.';
        bytes[0x382U] = 'd';
        bytes[0x383U] = 'l';
        bytes[0x384U] = 'l';
        bytes[0x385U] = 0U;
    }
    return bytes;
}

std::vector<std::uint8_t> makeExeWithCoreApiImport() {
    auto bytes = makeExe(false, true);
    const std::string moduleName = "kernel32.dll";
    for (std::size_t index = 0U; index < moduleName.size(); ++index) {
        bytes[0x380U + index] =
            static_cast<std::uint8_t>(moduleName[index]);
    }
    bytes[0x380U + moduleName.size()] = 0U;
    writeU64(bytes, 0x340U, 0x1190U);
    writeU64(bytes, 0x348U, 0U);
    writeU64(bytes, 0x360U, 0x1190U);
    writeU64(bytes, 0x368U, 0U);
    writeU16(bytes, 0x390U, 0U);
    const std::string functionName = "GetTickCount64";
    for (std::size_t index = 0U; index < functionName.size(); ++index) {
        bytes[0x392U + index] =
            static_cast<std::uint8_t>(functionName[index]);
    }
    bytes[0x392U + functionName.size()] = 0U;
    return bytes;
}

bool storeFile(wincompat::runtime::VirtualFileSystem& fileSystem,
               const std::string& path,
               const std::vector<std::uint8_t>& bytes) {
    std::uint32_t handle = 0U;
    std::uint32_t error = 0U;
    std::uint32_t written = 0U;
    if (!fileSystem.createFile(path, wincompat::runtime::kGenericWrite,
                               wincompat::runtime::kCreateAlways,
                               handle, error)) {
        return false;
    }
    const bool writeOk =
        fileSystem.writeFile(handle, bytes, written, error) &&
        written == bytes.size();
    std::uint32_t closeError = 0U;
    return fileSystem.closeHandle(handle, closeError) && writeOk;
}

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

} // namespace

int main() {
    using namespace wincompat;
    bool ok = true;

    {
        cpu::Memory64 memory(0x400000U);
        const auto file = makeExe();
        const auto result = runtime::bootstrapPE32PlusProcess(file, memory);
        const auto rsp = result.initialState.registers[
            cpu::registerIndex(cpu::Register64::rsp)];
        std::uint64_t returnAddress = 0U;
        ok &= expect(result.valid, "bootstraps a PE32+ EXE");
        ok &= expect(result.initialState.rip == kImageBase + 0x1000U,
                     "sets RIP to the mapped EXE entry point");
        ok &= expect((rsp & 0xFULL) == 8U,
                     "aligns the initial Windows x64 stack for process entry");
        ok &= expect(memory.read64(rsp, returnAddress) &&
                         returnAddress == result.exitAddress,
                     "places the process exit sentinel at the entry stack top");
        ok &= expect(result.codeRegions.size() == 1U &&
                         result.codeRegions[0U].base == kImageBase + 0x1000U,
                     "collects executable PE sections for multi-region execution");
        ok &= expect(memory.canExecute(result.initialState.rip, 1U) &&
                         memory.canWrite(result.stackBase, 1U),
                     "keeps image code executable and process stack writable");
        ok &= expect(result.pebBase != 0U && result.tebBase != 0U &&
                         result.initialState.gsBase == result.tebBase,
                     "allocates PEB/TEB and sets GS base to the TEB");
        std::uint64_t loaderPointer = 0U;
        std::uint64_t loadHead = 0U;
        std::uint64_t firstLoadLink = 0U;
        std::uint64_t lastLoadLink = 0U;
        std::uint64_t firstLoadFlink = 0U;
        std::uint64_t firstLoadBlink = 0U;
        ok &= expect(result.loaderDataBase != 0U &&
                         memory.read64(result.pebBase + runtime::kGuestPeb64LdrOffset, loaderPointer) &&
                         loaderPointer == result.loaderDataBase &&
                         memory.read64(loaderPointer + runtime::kGuestPebLdrData64InLoadOrderOffset, loadHead) &&
                         memory.read64(loadHead, firstLoadLink) &&
                         memory.read64(loadHead + 8U, lastLoadLink) &&
                         firstLoadLink == lastLoadLink &&
                         memory.read64(firstLoadLink, firstLoadFlink) &&
                         memory.read64(firstLoadLink + 8U, firstLoadBlink) &&
                         firstLoadFlink == loadHead && firstLoadBlink == loadHead,
                     "initializes PEB Ldr and a circular EXE load-order list");
        std::uint64_t parametersPointer = 0U;
        std::uint64_t imagePathBuffer = 0U;
        std::uint64_t commandLineBuffer = 0U;
        std::array<std::uint8_t, 2U> imagePathLength{};
        std::array<std::uint8_t, 2U> commandLineLength{};
        ok &= expect(result.processParametersBase != 0U &&
                         memory.read64(result.pebBase +
                             runtime::kGuestPeb64ProcessParametersOffset,
                             parametersPointer) &&
                         parametersPointer == result.processParametersBase &&
                         memory.readBytes(parametersPointer +
                             runtime::kGuestProcessParameters64ImagePathOffset,
                             imagePathLength) &&
                         memory.readBytes(parametersPointer +
                             runtime::kGuestProcessParameters64CommandLineOffset,
                             commandLineLength) &&
                         memory.read64(parametersPointer +
                             runtime::kGuestProcessParameters64ImagePathOffset + 8U,
                             imagePathBuffer) &&
                         memory.read64(parametersPointer +
                             runtime::kGuestProcessParameters64CommandLineOffset + 8U,
                             commandLineBuffer) &&
                         imagePathBuffer != 0U && commandLineBuffer != 0U &&
                         imagePathLength[0U] == 28U && imagePathLength[1U] == 0U &&
                         commandLineLength[0U] == 28U &&
                         commandLineLength[1U] == 0U,
                     "publishes UTF-16 image path and command line through PEB process parameters");
        std::uint64_t pebImageBase = 0U;
        std::uint64_t tebSelf = 0U;
        std::uint64_t tebPeb = 0U;
        std::uint64_t tebStackBase = 0U;
        std::uint64_t tebStackLimit = 0U;
        std::uint64_t tebProcessId = 0U;
        std::uint64_t tebThreadId = 0U;
        std::uint64_t tebLastError = 1U;
        std::uint8_t beingDebugged = 1U;
        ok &= expect(memory.read64(result.pebBase + 0x10U, pebImageBase) &&
                         pebImageBase == result.image.imageBase &&
                         memory.readBytes(result.pebBase + 0x02U,
                             std::span<std::uint8_t>(&beingDebugged, 1U)) &&
                         beingDebugged == 0U,
                     "initializes PEB image base and BeingDebugged fields");
        ok &= expect(memory.read64(result.tebBase + 0x30U, tebSelf) &&
                         tebSelf == result.tebBase &&
                         memory.read64(result.tebBase + 0x60U, tebPeb) &&
                         tebPeb == result.pebBase,
                     "initializes TEB self pointer and PEB link");
        ok &= expect(memory.read64(result.tebBase + 0x08U, tebStackBase) &&
                         tebStackBase == result.stackBase + result.stackSize &&
                         memory.read64(result.tebBase + 0x10U, tebStackLimit) &&
                         tebStackLimit == result.stackBase,
                     "initializes TEB stack bounds");
        ok &= expect(memory.read64(result.tebBase + 0x40U, tebProcessId) &&
                         tebProcessId == 1U &&
                         memory.read64(result.tebBase + 0x48U, tebThreadId) &&
                         tebThreadId == 1U &&
                         memory.read64(result.tebBase + 0x68U, tebLastError) &&
                         tebLastError == 0U,
                     "initializes TEB client IDs and thread last-error slot");

        auto released = result;
        ok &= expect(runtime::releaseGuestProcessBootstrap64(memory, released) &&
                         !released.valid && released.headerSize == 0U &&
                         released.image.imageBase == 0U &&
                         released.image.sections.empty() &&
                         released.stackBase == 0U && released.stackSize == 0U &&
                         released.pebBase == 0U && released.tebBase == 0U &&
                         released.processParametersBase == 0U &&
                         released.loaderDataBase == 0U &&
                         memory.mappedBytes() == 0U,
                     "releases the EXE image, stack, PEB, and TEB");
        ok &= expect(runtime::releaseGuestProcessBootstrap64(memory, released) &&
                         memory.mappedBytes() == 0U,
                     "allows an idempotent second bootstrap teardown");
    }

    {
        cpu::Memory64 memory(0x400000U);
        const auto file = makeExe(true);
        const auto result = runtime::bootstrapPE32PlusProcess(file, memory);
        ok &= expect(!result.valid && memory.mappedBytes() == 0U,
                     "rejects a DLL as the primary process image");
    }

    {
        cpu::Memory64 memory(0x400000U);
        const auto file = makeExe(false, true);
        const auto result = runtime::bootstrapPE32PlusProcess(file, memory);
        ok &= expect(!result.valid && memory.mappedBytes() == 0U,
                     "rejects imports until DLL/API composition is available");
    }

    {
        cpu::Memory64 memory(0x400000U);
        runtime::GuestProcessBootstrapOptions64 options{};
        options.stackBase = kImageBase + 0x1000U;
        const auto file = makeExe();
        const auto result =
            runtime::bootstrapPE32PlusProcess(file, memory, options);
        ok &= expect(!result.valid && memory.mappedBytes() == 0U,
                     "rolls back the mapped image when stack reservation collides");
    }

    {
        cpu::Memory64 memory(0x400000U);
        runtime::VirtualFileSystem fileSystem(1024U * 1024U);
        runtime::ApiRegistry registry;
        runtime::GuestModuleManager64 moduleManager(
            memory, fileSystem, registry);
        auto dependency = makeExe(true);
        writeU64(dependency, kOptionalOffset + 24U, 0x0000000180000000ULL);
        ok &= expect(storeFile(fileSystem, "C:/app/x.dll", dependency),
                     "stores the EXE's imported DLL in the virtual filesystem");
        const auto file = makeExe(false, true);
        const auto result = runtime::bootstrapPE32PlusProcess(
            file, "C:/app/main.exe", memory, moduleManager);
        ok &= expect(result.valid && moduleManager.loadedModuleCount() == 1U &&
                         registry.hasModule("x.dll"),
                     "loads and registers the EXE's imported DLL during bootstrap");
        ok &= expect(result.codeRegions.size() == 2U &&
                         result.codeRegions[1U].base == 0x0000000180001000ULL,
                     "adds the dependency DLL executable section to runtime regions");
        std::uint64_t loaderBase = 0U;
        std::uint64_t loadHead = 0U;
        std::uint64_t firstLink = 0U;
        std::uint64_t secondLink = 0U;
        std::uint64_t tailLink = 0U;
        std::uint64_t firstDllBase = 0U;
        std::uint64_t secondDllBase = 0U;
        const bool readLoaderBase = memory.read64(
            result.pebBase + runtime::kGuestPeb64LdrOffset, loaderBase);
        loadHead = loaderBase + runtime::kGuestPebLdrData64InLoadOrderOffset;
        const bool readLoadHead = readLoaderBase &&
            memory.read64(loadHead, firstLink) &&
            memory.read64(loadHead + 8U, tailLink);
        const bool readFirst = readLoadHead &&
            memory.read64(firstLink, secondLink);
        const bool readSecond = readFirst;
        const bool readTail = readLoadHead;
        const bool readFirstBase = readFirst && memory.read64(
            firstLink - runtime::kGuestLdrEntry64InLoadOrderLinksOffset +
                runtime::kGuestLdrEntry64DllBaseOffset, firstDllBase);
        const bool readSecondBase = readSecond && memory.read64(
            secondLink - runtime::kGuestLdrEntry64InLoadOrderLinksOffset +
                runtime::kGuestLdrEntry64DllBaseOffset, secondDllBase);
        ok &= expect(readLoaderBase && readLoadHead && readFirst && readSecond &&
                         readTail && readFirstBase && readSecondBase,
                     "reads PEB loader data and both load-order entries");
        ok &= expect(secondLink == tailLink,
                     "links the imported DLL as the final load-order entry");
        if (firstDllBase != result.image.imageBase ||
            secondDllBase != 0x0000000180000000ULL) {
            std::cerr << "loader diagnostics: image=" << std::hex
                      << result.image.imageBase << " first=" << firstDllBase
                      << " second=" << secondDllBase << " firstLink=" << firstLink
                      << " secondLink=" << secondLink << " head=" << loadHead
                      << std::dec << '\n';
        }
        ok &= expect(firstDllBase == result.image.imageBase,
                     "publishes the EXE as the first load-order entry");
        ok &= expect(secondDllBase == 0x0000000180000000ULL,
                     "publishes the imported DLL image base in load order");
    }

    {
        cpu::Memory64 memory(0x400000U);
        runtime::VirtualFileSystem fileSystem(1024U * 1024U);
        runtime::ApiRegistry registry;
        runtime::GuestModuleManager64 moduleManager(
            memory, fileSystem, registry);
        const auto file = makeExe(false, true);
        const auto result = runtime::bootstrapPE32PlusProcess(
            file, "C:/app/main.exe", memory, moduleManager);
        ok &= expect(!result.valid && moduleManager.loadedModuleCount() == 0U &&
                         memory.mappedBytes() == 0U,
                     "rolls back the EXE image and stack when a dependency is missing");
    }

    {
        cpu::Memory64 memory(0x400000U);
        runtime::VirtualFileSystem fileSystem(1024U * 1024U);
        runtime::ApiRegistry registry;
        runtime::GuestApiDispatcher64 dispatcher;
        runtime::Win32ApiEnvironment64 environment(42U, 7U);
        const auto installed = runtime::registerCoreWin32Apis64(
            registry, dispatcher, memory, environment,
            0x0000000050000000ULL);
        runtime::GuestModuleManager64 moduleManager(
            memory, fileSystem, registry);
        const auto file = makeExeWithCoreApiImport();
        const auto result = runtime::bootstrapPE32PlusProcess(
            file, "C:/app/main.exe", memory, moduleManager);
        std::uint64_t iatAddress = 0U;
        ok &= expect(installed.success && result.valid &&
                         memory.read64(kImageBase + 0x1160U, iatAddress),
                     "bootstraps an EXE that imports a built-in x64 Win32 API");
        pe::ImportedSymbol tickSymbol{};
        tickSymbol.name = "GetTickCount64";
        const auto registered = registry.resolve("kernel32.dll", tickSymbol);
        ok &= expect(iatAddress == registered.guestAddress &&
                         dispatcher.hasHandler(iatAddress) &&
                         memory.canExecute(iatAddress, 1U),
                     "binds the EXE IAT to the registered executable API thunk");
    }

    {
        cpu::Memory64 memory(0x400000U);
        runtime::GuestProcessBootstrapOptions64 options{};
        options.tebBase = options.pebBase;
        const auto file = makeExe();
        const auto result = runtime::bootstrapPE32PlusProcess(
            file, memory, options);
        ok &= expect(!result.valid && memory.mappedBytes() == 0U,
                     "rejects overlapping PEB and TEB mappings without leaks");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
