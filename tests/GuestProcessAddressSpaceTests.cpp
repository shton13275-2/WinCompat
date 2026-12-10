#include "wincompat/runtime/GuestProcessAddressSpace.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"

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

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
