#include "wincompat/runtime/ImportBinder.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kOptionalOffset = 0x98U;
constexpr std::size_t kSectionOffset = kOptionalOffset + 0xE0U;
constexpr std::size_t kImportDirectoryOffset =
    kOptionalOffset + 96U + 8U;

void writeU16(std::vector<std::uint8_t>& data,
              std::size_t offset,
              std::uint16_t value) {
    data[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    data[offset + 1U] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
}

void writeU32(std::vector<std::uint8_t>& data,
              std::size_t offset,
              std::uint32_t value) {
    for (unsigned int index = 0; index < 4U; ++index) {
        data[offset + index] =
            static_cast<std::uint8_t>((value >> (index * 8U)) & 0xFFU);
    }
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
    writeU32(bytes, kOptionalOffset + 16U, 0U); // No entry point in this fixture.
    writeU32(bytes, kOptionalOffset + 28U, 0x00400000U);
    writeU32(bytes, kOptionalOffset + 32U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 36U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 56U, 0x2000U);
    writeU32(bytes, kOptionalOffset + 60U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 92U, 16U);
    writeU32(bytes, kImportDirectoryOffset, 0x1100U);
    writeU32(bytes, kImportDirectoryOffset + 4U, 40U);

    const std::string sectionName = ".rdata";
    for (std::size_t index = 0; index < sectionName.size(); ++index) {
        bytes[kSectionOffset + index] =
            static_cast<std::uint8_t>(sectionName[index]);
    }
    writeU32(bytes, kSectionOffset + 8U, 0x0200U);
    writeU32(bytes, kSectionOffset + 12U, 0x1000U);
    writeU32(bytes, kSectionOffset + 16U, 0x0200U);
    writeU32(bytes, kSectionOffset + 20U, 0x0200U);
    writeU32(bytes, kSectionOffset + 36U, 0x40000040U); // Read-only.

    // IMAGE_IMPORT_DESCRIPTOR at RVA 0x1100.
    writeU32(bytes, 0x300U, 0x1180U); // OriginalFirstThunk.
    writeU32(bytes, 0x30CU, 0x1140U); // DLL name.
    writeU32(bytes, 0x310U, 0x1160U); // FirstThunk / IAT.

    const std::string moduleName = "KERNEL32.dll";
    for (std::size_t index = 0; index < moduleName.size(); ++index) {
        bytes[0x340U + index] =
            static_cast<std::uint8_t>(moduleName[index]);
    }

    writeU32(bytes, 0x380U, 0x11A0U); // Import-by-name.
    writeU32(bytes, 0x384U, 0x80000007U); // Ordinal 7.
    writeU32(bytes, 0x388U, 0U);

    writeU16(bytes, 0x3A0U, 2U);
    const std::string functionName = "ExitProcess";
    for (std::size_t index = 0; index < functionName.size(); ++index) {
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
    const auto file = makePE32WithImports();

    {
        wincompat::pe::LoadedImage32 loaded{};
        wincompat::cpu::Memory32 memory(0x5000U);
        const auto image = wincompat::pe::loadPE32(file, memory);
        loaded = image;
        ok &= expect(loaded.valid, "loads the PE32 image for binding");
        ok &= expect(memory.map(0x00700000U, 0x100U,
                                wincompat::cpu::MemoryPermissions{true, false, true}),
                     "maps guest API thunk memory");

        wincompat::runtime::ApiRegistry registry;
        ok &= expect(registry.registerModule("Kernel32.DLL"),
                     "registers a DLL module");
        ok &= expect(registry.registerFunction(
                         "KERNEL32.dll", "ExitProcess", 0x00700010U),
                     "registers an API by name");
        ok &= expect(registry.registerOrdinal(
                         "kernel32.dll", 7U, 0x00700020U),
                     "registers an API by ordinal");
        ok &= expect(!registry.registerFunction(
                         "kernel32.dll", "ExitProcess", 0x00700030U),
                     "rejects a duplicate function export");

        const auto bound = wincompat::runtime::bindPE32Imports(
            file, loaded, registry, memory);
        ok &= expect(bound.valid && bound.boundCount == 2U,
                     "binds both imported APIs into the IAT");

        std::uint32_t namedAddress = 0U;
        std::uint32_t ordinalAddress = 0U;
        ok &= expect(memory.read32(0x00401160U, namedAddress) &&
                         namedAddress == 0x00700010U,
                     "writes the named guest API address into the IAT");
        ok &= expect(memory.read32(0x00401164U, ordinalAddress) &&
                         ordinalAddress == 0x00700020U,
                     "writes the ordinal guest API address into the IAT");
        ok &= expect(!memory.write32(0x00401160U, 0U),
                     "restores the section's read-only protection");
    }

    {
        wincompat::cpu::Memory32 memory(0x5000U);
        const auto loaded =
            wincompat::pe::loadPE32(file, memory);
        ok &= expect(loaded.valid, "loads an image for unresolved-import test");

        wincompat::runtime::ApiRegistry registry;
        ok &= expect(registry.registerModule("kernel32.dll"),
                     "registers module without exports");
        const auto bound = wincompat::runtime::bindPE32Imports(
            file, loaded, registry, memory);
        ok &= expect(!bound.valid && bound.unresolved.size() == 2U,
                     "reports every unregistered import");
        ok &= expect(bound.unresolved[0].reason ==
                         wincompat::runtime::ApiLookupStatus::symbolNotRegistered,
                     "distinguishes an unregistered API from a missing DLL");
        std::uint32_t slot = 1U;
        ok &= expect(memory.read32(0x00401160U, slot) && slot == 0U,
                     "does not partially write the IAT when APIs are missing");
    }

    {
        wincompat::cpu::Memory32 memory(0x5000U);
        const auto loaded =
            wincompat::pe::loadPE32(file, memory);
        wincompat::runtime::ApiRegistry registry;
        const auto bound = wincompat::runtime::bindPE32Imports(
            file, loaded, registry, memory);
        ok &= expect(!bound.valid && bound.unresolved.size() == 2U &&
                         bound.unresolved[0].reason ==
                             wincompat::runtime::ApiLookupStatus::moduleNotRegistered,
                     "reports a missing DLL separately");
    }

    {
        wincompat::cpu::Memory32 memory(0x5000U);
        const auto loaded =
            wincompat::pe::loadPE32(file, memory);
        ok &= expect(memory.map(0x00700000U, 0x100U),
                     "maps non-executable API memory");
        wincompat::runtime::ApiRegistry registry;
        ok &= expect(registry.registerFunction(
                         "kernel32.dll", "ExitProcess", 0x00700010U),
                     "registers an address for executable validation");
        ok &= expect(registry.registerOrdinal(
                         "kernel32.dll", 7U, 0x00700020U),
                     "registers another address for executable validation");
        const auto bound = wincompat::runtime::bindPE32Imports(
            file, loaded, registry, memory);
        ok &= expect(!bound.valid &&
                         bound.error.find("not executable") != std::string::npos,
                     "rejects API addresses outside executable guest memory");
        std::uint32_t slot = 1U;
        ok &= expect(memory.read32(0x00401160U, slot) && slot == 0U,
                     "leaves the IAT unchanged when a thunk is invalid");
    }

    {
        wincompat::cpu::Memory32 memory(0x5000U);
        const auto loaded =
            wincompat::pe::loadPE32(file, memory);
        wincompat::runtime::ApiRegistry registry;
        ok &= expect(registry.registerFunction(
                         "kernel32.dll", "ExitProcess", 0x0000000100000010ULL),
                     "stores a 64-bit guest address in the shared API registry");
        ok &= expect(registry.registerOrdinal(
                         "kernel32.dll", 7U, 0x00700020U),
                     "registers the remaining 32-bit ordinal thunk");
        const auto bound = wincompat::runtime::bindPE32Imports(
            file, loaded, registry, memory);
        ok &= expect(!bound.valid &&
                         bound.error.find("exceeds the PE32 guest address space") !=
                             std::string::npos,
                     "rejects 64-bit thunk addresses when binding a PE32 image");
        std::uint32_t slot = 1U;
        ok &= expect(memory.read32(0x00401160U, slot) && slot == 0U,
                     "does not truncate a 64-bit thunk into the PE32 IAT");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
