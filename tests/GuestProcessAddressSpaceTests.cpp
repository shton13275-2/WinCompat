#include "wincompat/runtime/GuestProcessAddressSpace.hpp"
#include "wincompat/runtime/GuestProcessRuntime.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/Win32ModuleApi.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kOptionalOffset = 0x98U;
constexpr std::size_t kSectionOffset = kOptionalOffset + 0xE0U;

void writeU16(std::vector<std::uint8_t>& data,
              std::size_t offset,
              std::uint16_t value) {
    data[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    data[offset + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
}

void writeU32(std::vector<std::uint8_t>& data,
              std::size_t offset,
              std::uint32_t value) {
    for (unsigned int index = 0U; index < 4U; ++index) {
        data[offset + index] =
            static_cast<std::uint8_t>((value >> (index * 8U)) & 0xFFU);
    }
}

std::vector<std::uint8_t> makePE32() {
    std::vector<std::uint8_t> bytes(0x400U, 0U);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    writeU32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    writeU16(bytes, kPeOffset + 4U, 0x014CU);
    writeU16(bytes, kPeOffset + 6U, 1U);
    writeU16(bytes, kPeOffset + 20U, 0x00E0U);
    writeU16(bytes, kPeOffset + 22U, 0x010FU);

    writeU16(bytes, kOptionalOffset, 0x010BU);
    writeU32(bytes, kOptionalOffset + 16U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 28U, 0x00400000U);
    writeU32(bytes, kOptionalOffset + 32U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 36U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 56U, 0x2000U);
    writeU32(bytes, kOptionalOffset + 60U, 0x0200U);

    const std::string name = ".text";
    for (std::size_t index = 0U; index < name.size(); ++index) {
        bytes[kSectionOffset + index] =
            static_cast<std::uint8_t>(name[index]);
    }
    writeU32(bytes, kSectionOffset + 8U, 0x0100U);
    writeU32(bytes, kSectionOffset + 12U, 0x1000U);
    writeU32(bytes, kSectionOffset + 16U, 0x0200U);
    writeU32(bytes, kSectionOffset + 20U, 0x0200U);
    writeU32(bytes, kSectionOffset + 36U, 0x60000020U);

    for (std::size_t index = 0U; index < 0x200U; ++index) {
        bytes[0x200U + index] =
            static_cast<std::uint8_t>(index & 0xFFU);
    }
    return bytes;
}


std::vector<std::uint8_t> makePE32WithImports() {
    std::vector<std::uint8_t> bytes(0x400U, 0U);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    writeU32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    writeU16(bytes, kPeOffset + 4U, 0x014CU);
    writeU16(bytes, kPeOffset + 6U, 1U);
    writeU16(bytes, kPeOffset + 20U, 0x00E0U);
    writeU16(bytes, kPeOffset + 22U, 0x010FU);

    writeU16(bytes, kOptionalOffset, 0x010BU);
    writeU32(bytes, kOptionalOffset + 16U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 28U, 0x00400000U);
    writeU32(bytes, kOptionalOffset + 32U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 36U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 56U, 0x2000U);
    writeU32(bytes, kOptionalOffset + 60U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 92U, 16U);
    writeU32(bytes, kOptionalOffset + 96U + 8U, 0x1100U);
    writeU32(bytes, kOptionalOffset + 96U + 12U, 40U);

    const std::string name = ".text";
    for (std::size_t index = 0U; index < name.size(); ++index) {
        bytes[kSectionOffset + index] =
            static_cast<std::uint8_t>(name[index]);
    }
    writeU32(bytes, kSectionOffset + 8U, 0x0200U);
    writeU32(bytes, kSectionOffset + 12U, 0x1000U);
    writeU32(bytes, kSectionOffset + 16U, 0x0200U);
    writeU32(bytes, kSectionOffset + 20U, 0x0200U);
    writeU32(bytes, kSectionOffset + 36U, 0x60000020U);

    // IMAGE_IMPORT_DESCRIPTOR, DLL name, lookup table and IAT.
    writeU32(bytes, 0x300U, 0x1180U);
    writeU32(bytes, 0x30CU, 0x1140U);
    writeU32(bytes, 0x310U, 0x1160U);

    const std::string moduleName = "KERNEL32.dll";
    for (std::size_t index = 0U; index < moduleName.size(); ++index) {
        bytes[0x340U + index] =
            static_cast<std::uint8_t>(moduleName[index]);
    }

    writeU32(bytes, 0x380U, 0x11A0U);
    writeU32(bytes, 0x384U, 0x80000007U);
    writeU32(bytes, 0x388U, 0U);

    writeU16(bytes, 0x3A0U, 2U);
    const std::string functionName = "ExitProcess";
    for (std::size_t index = 0U; index < functionName.size(); ++index) {
        bytes[0x3A2U + index] =
            static_cast<std::uint8_t>(functionName[index]);
    }
    return bytes;
}


std::vector<std::uint8_t> makeExportingDll() {
    std::vector<std::uint8_t> bytes(0x600U, 0U);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    writeU32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    writeU16(bytes, kPeOffset + 4U, 0x014CU);
    writeU16(bytes, kPeOffset + 6U, 2U);
    writeU16(bytes, kPeOffset + 20U, 0x00E0U);
    writeU16(bytes, kPeOffset + 22U, 0x210FU);
    writeU16(bytes, kOptionalOffset, 0x010BU);
    writeU32(bytes, kOptionalOffset + 28U, 0x00600000U);
    writeU32(bytes, kOptionalOffset + 32U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 36U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 56U, 0x3000U);
    writeU32(bytes, kOptionalOffset + 60U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 92U, 16U);
    writeU32(bytes, kOptionalOffset + 96U, 0x2000U);
    writeU32(bytes, kOptionalOffset + 100U, 0x100U);

    const std::string textName = ".text";
    for (std::size_t index = 0U; index < textName.size(); ++index) {
        bytes[kSectionOffset + index] =
            static_cast<std::uint8_t>(textName[index]);
    }
    writeU32(bytes, kSectionOffset + 8U, 0x0200U);
    writeU32(bytes, kSectionOffset + 12U, 0x1000U);
    writeU32(bytes, kSectionOffset + 16U, 0x0200U);
    writeU32(bytes, kSectionOffset + 20U, 0x0200U);
    writeU32(bytes, kSectionOffset + 36U, 0x60000020U);

    const auto dataSection = kSectionOffset + 40U;
    const std::string dataName = ".rdata";
    for (std::size_t index = 0U; index < dataName.size(); ++index) {
        bytes[dataSection + index] =
            static_cast<std::uint8_t>(dataName[index]);
    }
    writeU32(bytes, dataSection + 8U, 0x0200U);
    writeU32(bytes, dataSection + 12U, 0x2000U);
    writeU32(bytes, dataSection + 16U, 0x0200U);
    writeU32(bytes, dataSection + 20U, 0x0400U);
    writeU32(bytes, dataSection + 36U, 0x40000040U);

    writeU32(bytes, 0x40CU, 0x2080U);
    writeU32(bytes, 0x410U, 1U);
    writeU32(bytes, 0x414U, 1U);
    writeU32(bytes, 0x418U, 1U);
    writeU32(bytes, 0x41CU, 0x2040U);
    writeU32(bytes, 0x420U, 0x2044U);
    writeU32(bytes, 0x424U, 0x2048U);
    writeU32(bytes, 0x440U, 0x1000U);
    writeU32(bytes, 0x444U, 0x2090U);
    writeU16(bytes, 0x448U, 0U);

    const std::string moduleName = "sample.dll";
    for (std::size_t index = 0U; index < moduleName.size(); ++index) {
        bytes[0x480U + index] =
            static_cast<std::uint8_t>(moduleName[index]);
    }
    const std::string functionName = "SampleFunction";
    for (std::size_t index = 0U; index < functionName.size(); ++index) {
        bytes[0x490U + index] =
            static_cast<std::uint8_t>(functionName[index]);
    }
    bytes[0x200U] = 0x90U;
    return bytes;
}

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

} // namespace

int main() {
    bool ok = true;
    const auto executable = makePE32();

    wincompat::runtime::GuestProcessAddressSpaceOptions32 options{};
    options.memoryCapacityBytes = 128U * 1024U;
    options.primaryStackBase = 0x70000000U;
    options.primaryStackSize = 16U * 1024U;

    wincompat::runtime::GuestProcessAddressSpace32 first(options);
    wincompat::runtime::GuestProcessAddressSpace32 second(options);

    ok &= expect(first.loadExecutable(executable),
                 "loads the main image and primary stack for process one");
    ok &= expect(second.loadExecutable(executable),
                 "loads the same image at equal virtual addresses for process two");
    ok &= expect(first.ready() && second.ready(),
                 "marks both independently loaded address spaces ready");
    wincompat::runtime::ApiRegistry emptyRegistry;
    const auto firstImports = first.bindImports(emptyRegistry);
    const auto secondImports = second.bindImports(emptyRegistry);
    ok &= expect(firstImports.valid && secondImports.valid &&
                     first.executionReady() && second.executionReady() &&
                     first.importsBound() && second.importsBound(),
                 "marks import-free images ready for execution after binding");
    ok &= expect(first.mainImage().imageBase == 0x00400000U &&
                     second.mainImage().imageBase == 0x00400000U,
                 "allows separate processes to use the same image base");

    const auto firstState = first.initialCpuState();
    const auto secondState = second.initialCpuState();
    ok &= expect(firstState.eip == 0x00401000U &&
                     secondState.eip == 0x00401000U,
                 "initializes each process at its own executable entry point");
    ok &= expect(firstState.registers[
                         static_cast<std::size_t>(wincompat::cpu::Register32::esp)] ==
                     0x70004000U &&
                     secondState.registers[
                         static_cast<std::size_t>(wincompat::cpu::Register32::esp)] ==
                     0x70004000U,
                 "initializes each process with its own primary stack pointer");

    constexpr std::uint32_t kStackValue = 0x1234ABCDU;
    ok &= expect(first.primaryStack() != nullptr &&
                     first.primaryStack()->push32(kStackValue),
                 "writes to process one's primary stack");
    std::uint32_t observed = 0U;
    ok &= expect(second.memory().read32(0x70003FFCU, observed) &&
                     observed == 0U,
                 "process two cannot observe process one's stack contents");

    std::uint8_t imageByte = 0U;
    ok &= expect(first.memory().read8(0x00401005U, imageByte) &&
                     imageByte == 5U,
                 "process one has its own mapped executable image");
    ok &= expect(second.memory().read8(0x00401005U, imageByte) &&
                     imageByte == 5U,
                 "process two has an independent copy of the executable image");

    ok &= expect(!first.loadExecutable(executable) &&
                     first.error().find("only one executable") != std::string::npos,
                 "rejects a second executable load into the same address space");

    auto invalidExecutable = executable;
    invalidExecutable[0] = 0U;
    wincompat::runtime::GuestProcessAddressSpace32 invalid(options);
    ok &= expect(!invalid.loadExecutable(invalidExecutable) &&
                     !invalid.ready() && !invalid.error().empty(),
                 "reports an invalid executable without publishing a ready process");

    auto overlappingOptions = options;
    overlappingOptions.primaryStackBase = 0x00401000U;
    wincompat::runtime::GuestProcessAddressSpace32 overlapping(overlappingOptions);
    ok &= expect(!overlapping.loadExecutable(executable) &&
                     !overlapping.ready(),
                 "rejects a primary stack that overlaps the executable image");


    {
        const auto importedExecutable = makePE32WithImports();
        wincompat::runtime::GuestProcessAddressSpace32 imported(options);
        ok &= expect(imported.loadExecutable(importedExecutable),
                     "maps a process image containing normal imports");
        ok &= expect(!imported.executionReady(),
                     "does not expose an imported executable as runnable before binding");

        wincompat::runtime::ApiRegistry registry;
        ok &= expect(registry.registerModule("kernel32.dll"),
                     "registers the imported kernel32 module");
        auto binding = imported.bindImports(registry);
        std::uint32_t originalSlot = 1U;
        ok &= expect(!binding.valid && binding.unresolved.size() == 2U &&
                         imported.memory().read32(0x00401160U, originalSlot) &&
                         originalSlot == 0U,
                     "keeps the IAT unchanged when imported exports are missing");

        constexpr std::uint32_t kApiThunkBase = 0x71000000U;
        ok &= expect(imported.memory().map(
                         kApiThunkBase, 0x100U,
                         {true, false, true}),
                     "maps process-local executable API thunk memory");
        ok &= expect(registry.registerFunction(
                         "kernel32.dll", "ExitProcess", kApiThunkBase + 0x10U),
                     "registers a named process API export");
        ok &= expect(registry.registerOrdinal(
                         "kernel32.dll", 7U, kApiThunkBase + 0x20U),
                     "registers an ordinal process API export");

        binding = imported.bindImports(registry);
        std::uint32_t namedAddress = 0U;
        std::uint32_t ordinalAddress = 0U;
        ok &= expect(binding.valid && binding.boundCount == 2U &&
                         imported.executionReady() &&
                         imported.boundImportCount() == 2U,
                     "successfully binds every main executable import");
        ok &= expect(imported.memory().read32(0x00401160U, namedAddress) &&
                         namedAddress == kApiThunkBase + 0x10U &&
                         imported.memory().read32(0x00401164U, ordinalAddress) &&
                         ordinalAddress == kApiThunkBase + 0x20U,
                     "writes named and ordinal function addresses into the process IAT");
        ok &= expect(!imported.memory().write32(0x00401160U, 0U),
                     "restores the imported section's read-only protection");

        const auto repeatedBinding = imported.bindImports(registry);
        ok &= expect(repeatedBinding.valid &&
                         repeatedBinding.boundCount == 2U,
                     "makes successful import binding idempotent");
    }


    {
        auto importedExecutable = makePE32WithImports();
        std::fill(importedExecutable.begin() + 0x340,
                  importedExecutable.begin() + 0x360, 0U);
        const std::string importedDllName = "sample.dll";
        for (std::size_t index = 0U; index < importedDllName.size(); ++index) {
            importedExecutable[0x340U + index] =
                static_cast<std::uint8_t>(importedDllName[index]);
        }
        writeU32(importedExecutable, 0x384U, 0U);
        std::fill(importedExecutable.begin() + 0x3A2,
                  importedExecutable.begin() + 0x3C0, 0U);
        const std::string importedFunction = "SampleFunction";
        for (std::size_t index = 0U; index < importedFunction.size(); ++index) {
            importedExecutable[0x3A2U + index] =
                static_cast<std::uint8_t>(importedFunction[index]);
        }

        wincompat::runtime::GuestProcessAddressSpace32 process(options);
        ok &= expect(process.loadExecutable(importedExecutable),
                     "maps a main executable with a third-party DLL import");

        wincompat::runtime::VirtualFileSystem fileSystem(1024U * 1024U);
        const auto dllBytes = makeExportingDll();
        std::uint32_t fileHandle = 0U;
        std::uint32_t fileError = 0U;
        ok &= expect(fileSystem.createFile(
                         "C:\\Apps\\sample.dll",
                         wincompat::runtime::kGenericRead |
                             wincompat::runtime::kGenericWrite,
                         wincompat::runtime::kCreateAlways,
                         fileHandle, fileError),
                     "creates an imported DLL beside the executable");
        std::uint32_t bytesWritten = 0U;
        ok &= expect(fileSystem.writeFile(
                         fileHandle, dllBytes, bytesWritten, fileError) &&
                         bytesWritten == dllBytes.size(),
                     "writes the imported DLL into the virtual filesystem");
        ok &= expect(fileSystem.closeHandle(fileHandle, fileError),
                     "closes the imported DLL setup handle");

        wincompat::runtime::ApiRegistry registry;
        wincompat::runtime::GuestModuleManager modules(
            process.memory(), fileSystem, registry);
        const auto binding = process.loadDependenciesAndBindImports(
            fileSystem, modules, "C:\\Apps\\Demo.exe", registry);
        std::uint32_t resolvedAddress = 0U;
        ok &= expect(binding.valid && binding.boundCount == 1U &&
                         process.executionReady() &&
                         modules.loadedModuleCount() == 1U,
                     "loads the imported DLL and binds the main executable IAT");
        ok &= expect(process.memory().read32(
                         process.mainImage().imageBase + 0x1160U,
                         resolvedAddress) &&
                         resolvedAddress == 0x00601000U,
                     "binds the main EXE import to the loaded DLL export");

        const auto repeated = process.loadDependenciesAndBindImports(
            fileSystem, modules, "C:\\Apps\\Demo.exe", registry);
        ok &= expect(repeated.valid && repeated.boundCount == 1U &&
                         modules.loadedModuleCount() == 1U,
                     "does not acquire duplicate DLL references on retry");

        std::uint32_t releaseError = 0U;
        ok &= expect(process.releaseImportedDependencies(
                         modules, releaseError) &&
                         modules.loadedModuleCount() == 0U &&
                         !process.executionReady(),
                     "releases imported DLL references during process teardown");
    }

    {
        auto importedExecutable = makePE32WithImports();
        std::fill(importedExecutable.begin() + 0x340,
                  importedExecutable.begin() + 0x360, 0U);
        const std::string firstDllName = "sample.dll";
        for (std::size_t index = 0U; index < firstDllName.size(); ++index) {
            importedExecutable[0x340U + index] =
                static_cast<std::uint8_t>(firstDllName[index]);
        }
        writeU32(importedExecutable, 0x384U, 0U);
        const std::string importedFunction = "SampleFunction";
        std::fill(importedExecutable.begin() + 0x3A2,
                  importedExecutable.begin() + 0x3C0, 0U);
        for (std::size_t index = 0U; index < importedFunction.size(); ++index) {
            importedExecutable[0x3A2U + index] =
                static_cast<std::uint8_t>(importedFunction[index]);
        }

        // Append a second import descriptor that is intentionally missing.
        writeU32(importedExecutable, kOptionalOffset + 96U + 12U, 60U);
        writeU32(importedExecutable, 0x314U, 0x1190U);
        writeU32(importedExecutable, 0x320U, 0x1150U);
        writeU32(importedExecutable, 0x324U, 0x1170U);
        const std::string missingDllName = "missing.dll";
        for (std::size_t index = 0U; index < missingDllName.size(); ++index) {
            importedExecutable[0x350U + index] =
                static_cast<std::uint8_t>(missingDllName[index]);
        }
        writeU32(importedExecutable, 0x390U, 0x11B0U);
        writeU32(importedExecutable, 0x394U, 0U);
        writeU16(importedExecutable, 0x3B0U, 0U);
        for (std::size_t index = 0U; index < importedFunction.size(); ++index) {
            importedExecutable[0x3B2U + index] =
                static_cast<std::uint8_t>(importedFunction[index]);
        }

        wincompat::runtime::GuestProcessAddressSpace32 process(options);
        ok &= expect(process.loadExecutable(importedExecutable),
                     "maps an executable with a missing DLL dependency");
        wincompat::runtime::VirtualFileSystem fileSystem(1024U * 1024U);
        const auto dllBytes = makeExportingDll();
        std::uint32_t fileHandle = 0U;
        std::uint32_t fileError = 0U;
        ok &= expect(fileSystem.createFile(
                         "C:\\Apps\\sample.dll",
                         wincompat::runtime::kGenericRead |
                             wincompat::runtime::kGenericWrite,
                         wincompat::runtime::kCreateAlways,
                         fileHandle, fileError),
                     "creates the first DLL before the missing dependency");
        std::uint32_t bytesWritten = 0U;
        ok &= expect(fileSystem.writeFile(
                         fileHandle, dllBytes, bytesWritten, fileError) &&
                         bytesWritten == dllBytes.size() &&
                         fileSystem.closeHandle(fileHandle, fileError),
                     "stores the first DLL for the rollback test");

        wincompat::runtime::ApiRegistry registry;
        wincompat::runtime::GuestModuleManager modules(
            process.memory(), fileSystem, registry);
        const auto binding = process.loadDependenciesAndBindImports(
            fileSystem, modules, "C:\\Apps\\Missing.exe", registry);
        std::uint32_t firstIat = 1U;
        std::uint32_t secondIat = 1U;
        ok &= expect(!binding.valid &&
                         binding.error.find("missing.dll") != std::string::npos &&
                         modules.loadedModuleCount() == 0U &&
                         process.memory().read32(
                             process.mainImage().imageBase + 0x1160U,
                             firstIat) &&
                         process.memory().read32(
                             process.mainImage().imageBase + 0x1170U,
                             secondIat) &&
                         firstIat == 0U && secondIat == 0U &&
                         !process.executionReady(),
                     "rolls back an earlier DLL and leaves every IAT slot unchanged");
    }

    {
        auto importedExecutable = makePE32WithImports();
        // Resolve ExitProcess by name through the process-local API registry.
        writeU32(importedExecutable, 0x384U, 0U);

        wincompat::runtime::GuestProcessAddressSpaceOptions32 processOptions{};
        processOptions.memoryCapacityBytes = 1024U * 1024U;
        processOptions.primaryStackBase = 0x7FF00000U;
        processOptions.primaryStackSize = 64U * 1024U;
        wincompat::runtime::GuestProcessAddressSpace32 process(processOptions);
        ok &= expect(process.loadExecutable(importedExecutable),
                     "loads a main executable for process-runtime integration");

        wincompat::runtime::VirtualFileSystem fileSystem(1024U * 1024U);
        constexpr std::uint32_t childRoutineBase = 0x00800000U;
        constexpr std::uint32_t childRoutineSize = 20U;
        constexpr std::uint32_t threadApiIat = 0x00801000U;
        constexpr std::array<std::uint8_t, 20U> threadRoutine{{
            0x68U, 0x37U, 0x00U, 0x00U, 0x00U,         // push 55
            0xFFU, 0x15U, 0x00U, 0x10U, 0x80U, 0x00U,  // call [SetLastError]
            0x64U, 0xA1U, 0x34U, 0x00U, 0x00U, 0x00U,  // mov eax, fs:[TEB.LastErrorValue]
            0xC2U, 0x04U, 0x00U                        // ret 4
        }};
        const std::array<wincompat::runtime::GuestCodeRegion32, 2U>
            codeRegions{{
                {0x00401000U, 0x200U},
                {childRoutineBase, childRoutineSize}
            }};
        ok &= expect(
            process.memory().map(
                childRoutineBase, 0x1000U,
                wincompat::cpu::MemoryPermissions{true, true, false}) &&
                process.memory().writeBytes(childRoutineBase, threadRoutine) &&
                process.memory().protect(
                    childRoutineBase, 0x1000U,
                    wincompat::cpu::MemoryPermissions{true, false, true}) &&
                process.memory().map(
                    threadApiIat, 0x1000U,
                    wincompat::cpu::MemoryPermissions{true, true, false}),
            "maps isolated executable code and writable IAT pages for the child thread test");
        wincompat::runtime::GuestProcessRuntimeOptions32 runtimeOptions{};
        runtimeOptions.processId = 4242U;
        runtimeOptions.primaryThreadId = 77U;
        wincompat::runtime::GuestProcessRuntime32 runtime(
            process.memory(), *process.primaryStack(), fileSystem,
            std::span<const wincompat::runtime::GuestCodeRegion32>(
                codeRegions.data(), codeRegions.size()),
            runtimeOptions);

        ok &= expect(runtime.initialize(),
                     "initializes the process-local Win32 runtime before imports");
        const auto binding = runtime.loadMainExecutableDependencies(
            process, "C:\\Apps\\Demo.exe",
            "\"C:\\Apps\\Demo.exe\" --integration-test",
            "C:\\Apps");

        const auto bindingPeb = runtime.processEnvironment().pebAddress();
        const auto primaryTeb =
            runtime.processEnvironment().primaryTebAddress();
        wincompat::cpu::CpuState32 primaryCpuState{};
        ok &= expect(
            runtime.prepareCpuStateForCurrentThread(primaryCpuState) &&
                primaryCpuState.fsBase == primaryTeb &&
                runtime.threadScheduler().threadFsBase(77U) == primaryTeb,
            "prepares the primary CPU state with its mapped TEB as the FS base");
        const auto processParameters =
            runtime.processEnvironment().processParametersAddress();
        std::uint32_t pebImageBase = 0U;
        std::uint32_t pebProcessParameters = 0U;
        std::uint32_t commandLineBuffer = 0U;
        std::uint8_t commandLineFirstCharacter = 0U;
        std::uint32_t tebSelf = 0U;
        std::uint32_t tebProcessId = 0U;
        std::uint32_t tebThreadId = 0U;
        std::uint32_t tebPeb = 0U;
        std::uint32_t tebStackBase = 0U;
        std::uint32_t tebStackLimit = 0U;
        std::uint8_t beingDebugged = 1U;
        ok &= expect(
            runtime.processEnvironment().initialized() &&
                bindingPeb != 0U && primaryTeb != 0U &&
                process.memory().read8(
                    bindingPeb +
                        wincompat::runtime::kGuestPeb32BeingDebuggedOffset,
                    beingDebugged) &&
                beingDebugged == 0U &&
                process.memory().read32(
                    bindingPeb +
                        wincompat::runtime::kGuestPeb32ImageBaseOffset,
                    pebImageBase) &&
                pebImageBase == process.mainImage().imageBase &&
                processParameters != 0U &&
                process.memory().read32(
                    bindingPeb +
                        wincompat::runtime::kGuestPeb32ProcessParametersOffset,
                    pebProcessParameters) &&
                pebProcessParameters == processParameters &&
                process.memory().read32(
                    processParameters +
                        wincompat::runtime::kGuestProcessParameters32CommandLineOffset +
                        wincompat::runtime::kGuestUnicodeString32BufferOffset,
                    commandLineBuffer) &&
                process.memory().read8(
                    commandLineBuffer, commandLineFirstCharacter) &&
                commandLineFirstCharacter == '"' &&
                process.memory().read32(
                    primaryTeb + wincompat::runtime::kGuestTeb32SelfOffset,
                    tebSelf) &&
                tebSelf == primaryTeb &&
                process.memory().read32(
                    primaryTeb +
                        wincompat::runtime::kGuestTeb32ClientIdProcessOffset,
                    tebProcessId) &&
                tebProcessId == 4242U &&
                process.memory().read32(
                    primaryTeb +
                        wincompat::runtime::kGuestTeb32ClientIdThreadOffset,
                    tebThreadId) &&
                tebThreadId == 77U &&
                process.memory().read32(
                    primaryTeb +
                        wincompat::runtime::kGuestTeb32ProcessEnvironmentBlockOffset,
                    tebPeb) &&
                tebPeb == bindingPeb &&
                process.memory().read32(
                    primaryTeb + wincompat::runtime::kGuestTeb32StackBaseOffset,
                    tebStackBase) &&
                tebStackBase == process.primaryStack()->top() &&
                process.memory().read32(
                    primaryTeb + wincompat::runtime::kGuestTeb32StackLimitOffset,
                    tebStackLimit) &&
                tebStackLimit == process.primaryStack()->base() &&
                !process.memory().canExecute(
                    bindingPeb, wincompat::runtime::kGuestEnvironmentPageSize32) &&
                !process.memory().canExecute(
                    primaryTeb,
                    wincompat::runtime::kGuestEnvironmentPageSize32),
            "initializes the x86 PEB and primary TEB with process, image, and stack metadata");
        wincompat::pe::ImportedSymbol exitProcessSymbol{};
        exitProcessSymbol.name = "ExitProcess";
        const auto registeredExitProcess = runtime.apiRegistry().resolve(
            "kernel32.dll", exitProcessSymbol);
        std::uint32_t resolvedExitProcess = 0U;
        ok &= expect(
            binding.valid && binding.boundCount == 1U &&
                process.executionReady() &&
                registeredExitProcess.status ==
                    wincompat::runtime::ApiLookupStatus::found &&
                process.memory().read32(
                    process.mainImage().imageBase + 0x1160U,
                    resolvedExitProcess) &&
                resolvedExitProcess == registeredExitProcess.guestAddress,
            "loads built-in DLL dependencies and binds the main IAT through the process runtime");

        const auto loaderModules = runtime.moduleManager().snapshotLoadedModules();
        std::uint32_t pebLoaderData = 0U;
        std::uint32_t loadOrderFirst = 0U;
        std::uint32_t loadOrderBackward = 0U;
        std::uint32_t loadedMainBase = 0U;
        std::uint32_t initOrderFirst = 0U;
        const auto expectedMainEntry =
            runtime.processEnvironment().loaderDataAddress() +
            wincompat::runtime::kGuestPebLdrData32Length;
        ok &= expect(
            runtime.processEnvironment().loaderDataInitialized() &&
                loaderModules.empty() &&
                process.memory().read32(
                    bindingPeb + wincompat::runtime::kGuestPeb32LoaderDataOffset,
                    pebLoaderData) &&
                pebLoaderData ==
                    runtime.processEnvironment().loaderDataAddress() &&
                process.memory().read32(
                    pebLoaderData +
                        wincompat::runtime::kGuestLdrData32InLoadOrderOffset,
                    loadOrderFirst) &&
                loadOrderFirst == expectedMainEntry &&
                process.memory().read32(loadOrderFirst + 0x18U, loadedMainBase) &&
                loadedMainBase == process.mainImage().imageBase &&
                process.memory().read32(loadOrderFirst, loadOrderBackward) &&
                loadOrderBackward == pebLoaderData +
                    wincompat::runtime::kGuestLdrData32InLoadOrderOffset &&
                process.memory().read32(
                    pebLoaderData +
                        wincompat::runtime::kGuestLdrData32InInitializationOrderOffset,
                    initOrderFirst) &&
                initOrderFirst == pebLoaderData +
                    wincompat::runtime::kGuestLdrData32InInitializationOrderOffset &&
                !process.memory().canExecute(
                    pebLoaderData,
                    runtime.processEnvironment().loaderDataSize()),
            "publishes the main EXE and empty physical-DLL lists in the PEB loader data");

        std::uint32_t pebProcessHeap = 0U;
        ok &= expect(
            process.memory().read32(
                bindingPeb + wincompat::runtime::kGuestPeb32ProcessHeapOffset,
                pebProcessHeap) &&
                pebProcessHeap == runtime.memoryManager().processHeapHandle() &&
                runtime.memoryManager().processHeapReady() &&
                process.memory().canRead(pebProcessHeap, 0x1000U) &&
                process.memory().canWrite(pebProcessHeap, 0x1000U) &&
                !process.memory().canExecute(pebProcessHeap, 0x1000U),
            "connects PEB.ProcessHeap to the same mapped heap used by GetProcessHeap");

        std::uint32_t runtimeTlsIndex =
            wincompat::runtime::kGuestTlsOutOfIndexes;
        std::uint32_t primaryTebTlsValue = 0U;
        std::uint32_t clearedPrimaryTebTlsValue = 1U;
        const bool runtimeTlsAllocated =
            runtime.threadScheduler().allocateTlsIndex(runtimeTlsIndex);
        const bool runtimeTlsStored = runtimeTlsAllocated &&
            runtime.threadScheduler().setTlsValue(
                runtimeTlsIndex, 0xA1B2C3D4U);
        const bool primaryTebTlsMirrored = runtimeTlsStored &&
            process.memory().read32(
                primaryTeb +
                    wincompat::runtime::kGuestTeb32TlsSlotsOffset +
                    runtimeTlsIndex * 4U,
                primaryTebTlsValue) &&
            primaryTebTlsValue == 0xA1B2C3D4U;
        const bool runtimeTlsFreed = runtimeTlsAllocated &&
            runtime.threadScheduler().freeTlsIndex(runtimeTlsIndex);
        const bool primaryTebTlsCleared = runtimeTlsFreed &&
            process.memory().read32(
                primaryTeb +
                    wincompat::runtime::kGuestTeb32TlsSlotsOffset +
                    runtimeTlsIndex * 4U,
                clearedPrimaryTebTlsValue) &&
            clearedPrimaryTebTlsValue == 0U;
        ok &= expect(primaryTebTlsMirrored && primaryTebTlsCleared,
                     "mirrors TLS values into the primary TEB and clears freed slots");

        wincompat::pe::ImportedSymbol setLastErrorSymbol{};
        setLastErrorSymbol.name = "SetLastError";
        const auto setLastError = runtime.apiRegistry().resolve(
            "kernel32.dll", setLastErrorSymbol);
        ok &= expect(
            setLastError.status == wincompat::runtime::ApiLookupStatus::found &&
                process.memory().write32(
                    threadApiIat, setLastError.guestAddress),
            "prepares a child routine that calls SetLastError then reads TEB LastErrorValue through FS");

        runtime.environment().setLastError(1234U);
        std::uint32_t childThreadHandle = 0U;
        std::uint32_t childThreadError = 0U;
        ok &= expect(
            runtime.threadScheduler().createThread(
                childRoutineBase, 0U, childThreadHandle, childThreadError) &&
                childThreadError == 0U && childThreadHandle != 0U,
            "creates a child thread with a runtime-managed TEB");
        const auto childTebAddress =
            runtime.processEnvironment().threadTebAddress(childThreadHandle);
        std::uint32_t childTebThreadId = 0U;
        std::uint32_t childTebStackBase = 0U;
        std::uint32_t childTebStackLimit = 0U;
        ok &= expect(
            childTebAddress != 0U &&
                process.memory().read32(
                    childTebAddress +
                        wincompat::runtime::kGuestTeb32ClientIdThreadOffset,
                    childTebThreadId) &&
                childTebThreadId == childThreadHandle &&
                process.memory().read32(
                    childTebAddress + wincompat::runtime::kGuestTeb32StackBaseOffset,
                    childTebStackBase) &&
                process.memory().read32(
                    childTebAddress + wincompat::runtime::kGuestTeb32StackLimitOffset,
                    childTebStackLimit) &&
                childTebStackBase > childTebStackLimit &&
                runtime.threadScheduler().threadFsBase(childThreadHandle) ==
                    childTebAddress,
            "records the child's unique ID, stack bounds, and TEB-based FS register");

        const auto childStep = runtime.threadScheduler().runNextQuantum(100U);
        wincompat::runtime::GuestThreadInfo32 childThreadInfo{};
        std::uint32_t primaryTebLastError = 0U;
        const bool childWasScheduled =
            childStep.ranThread && childStep.threadId == childThreadHandle;
        const bool childTerminated =
            childStep.state ==
                wincompat::runtime::GuestThreadState32::terminated;
        const bool childInfoAvailable =
            runtime.threadScheduler().getThreadInfo(
                childThreadHandle, childThreadInfo, childThreadError);
        const bool childReturnedLastError =
            childInfoAvailable && childThreadInfo.exitCode == 55U;
        const bool primaryLastErrorRestored =
            runtime.environment().threadId() == 77U &&
            runtime.environment().lastError() == 1234U &&
            process.memory().read32(
                primaryTeb + wincompat::runtime::kGuestTeb32LastErrorValueOffset,
                primaryTebLastError) &&
            primaryTebLastError == 1234U;
        const bool childTebRecordReleased =
            runtime.processEnvironment().threadTebAddress(
                childThreadHandle) == 0U;
        const bool childTebPageUnmapped =
            !process.memory().canRead(
                childTebAddress,
                wincompat::runtime::kGuestEnvironmentPageSize32);
        ok &= expect(childWasScheduled, "schedules the child thread");
        ok &= expect(childTerminated, "terminates the child thread routine");
        ok &= expect(childReturnedLastError,
                     "returns the child thread's GetLastError value");
        ok &= expect(primaryLastErrorRestored,
                     "restores the primary thread's independent LastErrorValue");
        ok &= expect(childTebRecordReleased,
                     "removes the child TEB from the thread map at termination");
        ok &= expect(childTebPageUnmapped,
                     "unmaps the child TEB page at termination");

        const auto dynamicDll = makeExportingDll();
        std::uint32_t dynamicFileHandle = 0U;
        std::uint32_t dynamicFileError = 0U;
        ok &= expect(
            fileSystem.createFile(
                "C:\\Apps\\Dynamic.dll",
                wincompat::runtime::kGenericRead |
                    wincompat::runtime::kGenericWrite,
                wincompat::runtime::kCreateAlways,
                dynamicFileHandle, dynamicFileError),
            "creates a virtual DLL for dynamic loader-list testing");
        std::uint32_t dynamicBytesWritten = 0U;
        ok &= expect(
            fileSystem.writeFile(
                dynamicFileHandle, dynamicDll,
                dynamicBytesWritten, dynamicFileError) &&
                dynamicBytesWritten == dynamicDll.size() &&
                fileSystem.closeHandle(dynamicFileHandle, dynamicFileError),
            "stores the dynamic DLL in the process virtual filesystem");

        std::uint32_t dynamicModuleHandle = 0U;
        std::uint32_t dynamicLoadError = 0U;
        ok &= expect(
            runtime.moduleManager().loadLibrary(
                "C:\\Apps\\Dynamic.dll",
                dynamicModuleHandle, dynamicLoadError) &&
                dynamicLoadError == 0U &&
                dynamicModuleHandle == 0x00600000U &&
                runtime.loaderDataRefreshError() == 0U,
            "refreshes PEB loader lists after a successful dynamic DLL load");

        const auto dynamicLoaderAddress =
            runtime.processEnvironment().loaderDataAddress();
        const auto dynamicLoadHead = dynamicLoaderAddress +
            wincompat::runtime::kGuestLdrData32InLoadOrderOffset;
        const auto dynamicMainEntry = dynamicLoaderAddress +
            wincompat::runtime::kGuestPebLdrData32Length;
        const auto dynamicDllEntry = dynamicMainEntry +
            wincompat::runtime::kGuestLdrDataTableEntry32Size;
        std::uint32_t dynamicPldr = 0U;
        std::uint32_t dynamicFirstEntry = 0U;
        std::uint32_t dynamicNextEntry = 0U;
        std::uint32_t dynamicDllBase = 0U;
        std::uint32_t dynamicInitEntry = 0U;
        ok &= expect(
            process.memory().read32(
                bindingPeb + wincompat::runtime::kGuestPeb32LoaderDataOffset,
                dynamicPldr) &&
                dynamicPldr == dynamicLoaderAddress &&
                process.memory().read32(
                    dynamicLoadHead, dynamicFirstEntry) &&
                dynamicFirstEntry == dynamicMainEntry &&
                process.memory().read32(
                    dynamicMainEntry, dynamicNextEntry) &&
                dynamicNextEntry == dynamicDllEntry &&
                process.memory().read32(
                    dynamicDllEntry + wincompat::runtime::kGuestLdrEntry32DllBaseOffset,
                    dynamicDllBase) &&
                dynamicDllBase == dynamicModuleHandle &&
                process.memory().read32(
                    dynamicLoaderAddress +
                        wincompat::runtime::kGuestLdrData32InInitializationOrderOffset,
                    dynamicInitEntry) &&
                dynamicInitEntry == dynamicDllEntry +
                    wincompat::runtime::kGuestLdrEntry32InInitializationOrderLinksOffset,
            "adds dynamically loaded DLL entries to all PEB loader lists");

        std::uint32_t dynamicFreeError = 0U;
        ok &= expect(
            runtime.moduleManager().freeLibrary(
                dynamicModuleHandle, dynamicFreeError) &&
                dynamicFreeError == 0U &&
                runtime.moduleManager().loadedModuleCount() == 0U &&
                runtime.loaderDataRefreshError() == 0U,
            "refreshes PEB loader lists after a successful DLL unload");
        std::uint32_t dynamicMainForward = 0U;
        std::uint32_t dynamicInitHeadForward = 0U;
        ok &= expect(
            process.memory().read32(
                dynamicMainEntry, dynamicMainForward) &&
                dynamicMainForward == dynamicLoadHead &&
                process.memory().read32(
                    dynamicLoaderAddress +
                        wincompat::runtime::kGuestLdrData32InInitializationOrderOffset,
                    dynamicInitHeadForward) &&
                dynamicInitHeadForward == dynamicLoaderAddress +
                    wincompat::runtime::kGuestLdrData32InInitializationOrderOffset,
            "removes dynamically unloaded DLL entries from PEB loader lists");

        std::uint32_t releaseError = 0U;
        ok &= expect(runtime.releaseMainExecutableDependencies(
                         process, releaseError) &&
                         releaseError == 0U &&
                         !process.executionReady(),
                     "releases main executable DLL dependencies through the process runtime");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
