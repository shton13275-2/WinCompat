#include "wincompat/pe/PELoader64.hpp"
#include "wincompat/runtime/ImportBinder64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kOptionalOffset = 0x98U;
constexpr std::size_t kOptionalHeaderSize = 0xF0U;
constexpr std::size_t kSectionOffset = kOptionalOffset + kOptionalHeaderSize;
constexpr std::size_t kImportDirectoryOffset = kOptionalOffset + 112U + 8U;
constexpr std::uint64_t kImageBase = 0x0000000140000000ULL;
constexpr std::uint64_t kThunkAddress = 0x0000000180001000ULL;
constexpr std::uint64_t kInitialIatValue = 0xDEADBEEFDEADBEEFULL;

void writeU16(std::vector<std::uint8_t>& bytes,
              std::size_t offset,
              std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1U] =
        static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
}

void writeU32(std::vector<std::uint8_t>& bytes,
              std::size_t offset,
              std::uint32_t value) {
    for (unsigned int index = 0U; index < 4U; ++index) {
        bytes[offset + index] =
            static_cast<std::uint8_t>((value >> (index * 8U)) & 0xFFU);
    }
}

void writeU64(std::vector<std::uint8_t>& bytes,
              std::size_t offset,
              std::uint64_t value) {
    for (unsigned int index = 0U; index < 8U; ++index) {
        bytes[offset + index] =
            static_cast<std::uint8_t>((value >> (index * 8U)) & 0xFFU);
    }
}

void writeString(std::vector<std::uint8_t>& bytes,
                 std::size_t offset,
                 const std::string& value) {
    for (std::size_t index = 0U; index < value.size(); ++index) {
        bytes[offset + index] = static_cast<std::uint8_t>(value[index]);
    }
    bytes[offset + value.size()] = 0U;
}

std::vector<std::uint8_t> makePE32PlusWithImport() {
    std::vector<std::uint8_t> bytes(0x600U, 0U);
    bytes[0U] = 'M';
    bytes[1U] = 'Z';
    writeU32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    writeU16(bytes, kPeOffset + 4U, 0x8664U);
    writeU16(bytes, kPeOffset + 6U, 2U);
    writeU16(bytes, kPeOffset + 20U,
             static_cast<std::uint16_t>(kOptionalHeaderSize));
    writeU16(bytes, kPeOffset + 22U, 0x0022U);

    writeU16(bytes, kOptionalOffset, 0x020BU);
    writeU32(bytes, kOptionalOffset + 16U, 0x1000U);
    writeU64(bytes, kOptionalOffset + 24U, kImageBase);
    writeU32(bytes, kOptionalOffset + 32U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 36U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 56U, 0x3000U);
    writeU32(bytes, kOptionalOffset + 60U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 108U, 16U);
    writeU32(bytes, kImportDirectoryOffset, 0x2000U);
    writeU32(bytes, kImportDirectoryOffset + 4U, 40U);

    const std::string textName = ".text";
    writeString(bytes, kSectionOffset, textName);
    writeU32(bytes, kSectionOffset + 8U, 0x0200U);
    writeU32(bytes, kSectionOffset + 12U, 0x1000U);
    writeU32(bytes, kSectionOffset + 16U, 0x0200U);
    writeU32(bytes, kSectionOffset + 20U, 0x0200U);
    writeU32(bytes, kSectionOffset + 36U, 0x60000020U);

    const auto dataSection = kSectionOffset + 40U;
    const std::string dataName = ".idata";
    writeString(bytes, dataSection, dataName);
    writeU32(bytes, dataSection + 8U, 0x0200U);
    writeU32(bytes, dataSection + 12U, 0x2000U);
    writeU32(bytes, dataSection + 16U, 0x0200U);
    writeU32(bytes, dataSection + 20U, 0x0400U);
    writeU32(bytes, dataSection + 36U, 0xC0000040U);

    for (std::size_t index = 0U; index < 0x200U; ++index) {
        bytes[0x200U + index] =
            static_cast<std::uint8_t>(index & 0xFFU);
    }

    // One import descriptor followed by the required null descriptor.
    writeU32(bytes, 0x400U, 0x2040U); // OriginalFirstThunk
    writeU32(bytes, 0x40CU, 0x2030U); // Name RVA
    writeU32(bytes, 0x410U, 0x2060U); // FirstThunk
    writeString(bytes, 0x430U, "kernel32.dll");

    writeU64(bytes, 0x440U, 0x2070U);
    writeU64(bytes, 0x448U, 0U);
    writeU64(bytes, 0x460U, kInitialIatValue);
    writeU16(bytes, 0x470U, 0U);
    writeString(bytes, 0x472U, "GetTickCount");
    return bytes;
}

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

bool loadImage(const std::vector<std::uint8_t>& file,
               wincompat::cpu::Memory64& memory,
               wincompat::pe::LoadedImage64& loaded) {
    loaded = wincompat::pe::loadPE32Plus(file, memory);
    return loaded.valid;
}

} // namespace

int main() {
    using wincompat::cpu::Memory64;
    using wincompat::cpu::MemoryPermissions64;
    using wincompat::runtime::ApiRegistry;
    using wincompat::runtime::bindPE32PlusImports;

    bool ok = true;
    const auto file = makePE32PlusWithImport();
    constexpr std::uint64_t iatAddress = kImageBase + 0x2060U;

    {
        Memory64 memory(0x10000U);
        wincompat::pe::LoadedImage64 loaded{};
        ok &= expect(loadImage(file, memory, loaded),
                     "loads a PE32+ image containing an import descriptor");
        ok &= expect(memory.map(kThunkAddress, 0x100U,
                                MemoryPermissions64{true, false, true}),
                     "maps an executable 64-bit API thunk");

        ApiRegistry registry;
        ok &= expect(registry.registerModule("KERNEL32.DLL"),
                     "registers the imported module case-insensitively");
        ok &= expect(registry.registerFunction(
                         "kernel32.dll", "GetTickCount", kThunkAddress),
                     "registers a guest API address above the 4-GiB boundary");

        const auto bound =
            bindPE32PlusImports(file, loaded, registry, memory);
        std::uint64_t value = 0U;
        ok &= expect(bound.valid && bound.boundCount == 1U,
                     "binds the PE32+ import table");
        ok &= expect(memory.read64(iatAddress, value) &&
                         value == kThunkAddress,
                     "writes the complete 64-bit guest address into the IAT");
        ok &= expect(memory.canWrite(iatAddress, 8U) &&
                         !memory.canExecute(iatAddress, 8U),
                     "restores the original writable, non-executable IAT permissions");
    }

    {
        Memory64 memory(0x10000U);
        wincompat::pe::LoadedImage64 loaded{};
        ok &= expect(loadImage(file, memory, loaded),
                     "loads a fresh image for unresolved-import validation");
        ApiRegistry registry;
        const auto result =
            bindPE32PlusImports(file, loaded, registry, memory);
        std::uint64_t value = 0U;
        ok &= expect(!result.valid && result.unresolved.size() == 1U,
                     "reports an unregistered PE32+ import");
        ok &= expect(memory.read64(iatAddress, value) &&
                         value == kInitialIatValue,
                     "leaves the IAT unchanged when an import is unresolved");
    }

    {
        Memory64 memory(0x10000U);
        wincompat::pe::LoadedImage64 loaded{};
        ok &= expect(loadImage(file, memory, loaded),
                     "loads a fresh image for executable-thunk validation");
        ok &= expect(memory.map(kThunkAddress, 0x100U,
                                MemoryPermissions64{true, true, false}),
                     "maps a non-executable 64-bit thunk address");
        ApiRegistry registry;
        ok &= expect(registry.registerFunction(
                         "kernel32.dll", "GetTickCount", kThunkAddress),
                     "registers the non-executable thunk address");
        const auto result =
            bindPE32PlusImports(file, loaded, registry, memory);
        std::uint64_t value = 0U;
        ok &= expect(!result.valid,
                     "rejects a registered address without execute permission");
        ok &= expect(memory.read64(iatAddress, value) &&
                         value == kInitialIatValue,
                     "preserves the IAT when the registered thunk is invalid");
    }

    {
        auto invalidFile = file;
        writeU32(invalidFile, 0x410U, 0x2FF0U);
        Memory64 memory(0x10000U);
        wincompat::pe::LoadedImage64 loaded{};
        ok &= expect(loadImage(invalidFile, memory, loaded),
                     "loads an image with an in-range but unmapped IAT RVA");
        ApiRegistry registry;
        ok &= expect(registry.registerFunction(
                         "kernel32.dll", "GetTickCount", kThunkAddress),
                     "registers the imported API for IAT-range validation");
        ok &= expect(memory.map(kThunkAddress, 0x100U,
                                MemoryPermissions64{true, false, true}),
                     "maps the API thunk for IAT-range validation");
        const auto result =
            bindPE32PlusImports(invalidFile, loaded, registry, memory);
        ok &= expect(!result.valid,
                     "rejects an IAT that does not lie inside a mapped image region");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
