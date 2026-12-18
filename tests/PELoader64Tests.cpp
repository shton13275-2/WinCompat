#include "wincompat/pe/PELoader64.hpp"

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
constexpr std::size_t kOptionalHeaderSize = 0xF0U;
constexpr std::size_t kSectionOffset = kOptionalOffset + kOptionalHeaderSize;
constexpr std::size_t kRelocationDirectoryOffset =
    kOptionalOffset + 112U + 5U * 8U;
constexpr std::uint64_t kPreferredBase = 0x0000000140000000ULL;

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

std::vector<std::uint8_t> makePE32Plus() {
    std::vector<std::uint8_t> bytes(0x400U, 0U);
    bytes[0U] = 'M';
    bytes[1U] = 'Z';
    writeU32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    writeU16(bytes, kPeOffset + 4U, 0x8664U);
    writeU16(bytes, kPeOffset + 6U, 1U);
    writeU16(bytes, kPeOffset + 20U,
             static_cast<std::uint16_t>(kOptionalHeaderSize));
    writeU16(bytes, kPeOffset + 22U, 0x0022U);

    writeU16(bytes, kOptionalOffset, 0x020BU);
    writeU32(bytes, kOptionalOffset + 16U, 0x1000U);
    writeU64(bytes, kOptionalOffset + 24U, kPreferredBase);
    writeU32(bytes, kOptionalOffset + 32U, 0x1000U);
    writeU32(bytes, kOptionalOffset + 36U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 56U, 0x2000U);
    writeU32(bytes, kOptionalOffset + 60U, 0x0200U);
    writeU32(bytes, kOptionalOffset + 108U, 16U);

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

    for (std::size_t index = 0U; index < 0x200U; ++index) {
        bytes[0x200U + index] =
            static_cast<std::uint8_t>(index & 0xFFU);
    }
    return bytes;
}

std::vector<std::uint8_t> makeRelocatablePE32Plus() {
    auto bytes = makePE32Plus();
    bytes.resize(0x600U, 0U);
    writeU16(bytes, kPeOffset + 6U, 2U);
    writeU32(bytes, kOptionalOffset + 56U, 0x3000U);
    writeU32(bytes, kRelocationDirectoryOffset, 0x2000U);
    writeU32(bytes, kRelocationDirectoryOffset + 4U, 12U);

    // The pointer at RVA 0x1010 receives a DIR64 relocation.
    writeU64(bytes, 0x210U, kPreferredBase + 0x1234U);

    const auto secondSection = kSectionOffset + 40U;
    const std::string relocationName = ".reloc";
    for (std::size_t index = 0U; index < relocationName.size(); ++index) {
        bytes[secondSection + index] =
            static_cast<std::uint8_t>(relocationName[index]);
    }
    writeU32(bytes, secondSection + 8U, 0x0100U);
    writeU32(bytes, secondSection + 12U, 0x2000U);
    writeU32(bytes, secondSection + 16U, 0x0200U);
    writeU32(bytes, secondSection + 20U, 0x0400U);
    writeU32(bytes, secondSection + 36U, 0x42000040U);

    writeU32(bytes, 0x400U, 0x1000U);
    writeU32(bytes, 0x404U, 12U);
    writeU16(bytes, 0x408U, 0xA010U);
    writeU16(bytes, 0x40AU, 0x0000U);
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
    using wincompat::cpu::Memory64;
    using wincompat::pe::PE32PlusLoadOptions;
    using wincompat::pe::loadPE32Plus;

    {
        const auto file = makePE32Plus();
        Memory64 memory(0x4000U);
        const auto loaded = loadPE32Plus(file, memory);
        ok &= expect(loaded.valid, "maps a valid PE32+ x64 image");
        ok &= expect(loaded.imageBase == kPreferredBase,
                     "uses the preferred 64-bit image base");
        ok &= expect(loaded.hasEntryPoint &&
                         loaded.entryPoint == kPreferredBase + 0x1000U,
                     "converts the PE32+ entry-point RVA to a 64-bit address");
        ok &= expect(loaded.sections.size() == 1U &&
                         loaded.sections[0U].base == kPreferredBase + 0x1000U,
                     "reports the mapped 64-bit section address");

        std::array<std::uint8_t, 2U> header{};
        ok &= expect(memory.readBytes(kPreferredBase, header) &&
                         header[0U] == 'M' && header[1U] == 'Z',
                     "copies PE32+ headers to guest memory");
        ok &= expect(!memory.canWrite(kPreferredBase, 1U) &&
                         !memory.canExecute(kPreferredBase, 1U),
                     "keeps PE32+ headers read-only and non-executable");

        std::array<std::uint8_t, 1U> sectionByte{};
        ok &= expect(memory.readBytes(kPreferredBase + 0x1005U, sectionByte) &&
                         sectionByte[0U] == 5U &&
                         memory.canExecute(kPreferredBase + 0x1000U, 1U) &&
                         !memory.canWrite(kPreferredBase + 0x1000U, 1U),
                     "copies executable section data and applies RX permissions");
    }

    {
        auto file = makePE32Plus();
        writeU32(file, kSectionOffset + 8U, 0x0300U);
        Memory64 memory(0x4000U);
        const auto loaded = loadPE32Plus(file, memory);
        std::array<std::uint8_t, 1U> zero{0xFFU};
        ok &= expect(loaded.valid &&
                         memory.readBytes(kPreferredBase + 0x1200U, zero) &&
                         zero[0U] == 0U,
                     "zero-fills the virtual tail of a PE32+ section");
    }

    {
        auto file = makePE32Plus();
        writeU32(file, kSectionOffset + 36U, 0xE0000020U);
        Memory64 memory(0x4000U);
        const auto loaded = loadPE32Plus(file, memory);
        ok &= expect(!loaded.valid && memory.mappedBytes() == 0U,
                     "rejects writable and executable PE32+ sections before mapping");
    }

    {
        auto file = makePE32Plus();
        writeU32(file, kSectionOffset + 36U, 0x40000040U);
        Memory64 memory(0x4000U);
        const auto loaded = loadPE32Plus(file, memory);
        ok &= expect(!loaded.valid && memory.mappedBytes() == 0U,
                     "requires the PE32+ entry point to be executable");
    }

    {
        auto file = makePE32Plus();
        Memory64 memory(0x100U);
        const auto loaded = loadPE32Plus(file, memory);
        ok &= expect(!loaded.valid && memory.mappedBytes() == 0U,
                     "rejects an image larger than the 64-bit guest memory budget");
    }

    {
        auto file = makePE32Plus();
        Memory64 memory(0x4000U);
        ok &= expect(memory.map(kPreferredBase + 0x1000U, 0x100U),
                     "prepares a conflicting 64-bit guest mapping");
        const auto loaded = loadPE32Plus(file, memory);
        ok &= expect(!loaded.valid && memory.mappedBytes() == 0x100U,
                     "rolls back PE32+ mappings without removing pre-existing memory");
    }

    {
        auto file = makePE32Plus();
        writeU64(file, kOptionalOffset + 24U, 0x00007FFFFFFF0000ULL);
        writeU32(file, kOptionalOffset + 56U, 0x00020000U);
        Memory64 memory(0x4000U);
        const auto loaded = loadPE32Plus(file, memory);
        ok &= expect(!loaded.valid && memory.mappedBytes() == 0U,
                     "rejects PE32+ images that cross the canonical user-space boundary");
    }

    {
        const auto file = makePE32Plus();
        Memory64 memory(0x4000U);
        const PE32PlusLoadOptions options{ kPreferredBase + 0x1000U };
        const auto loaded = loadPE32Plus(file, memory, options);
        ok &= expect(!loaded.valid && memory.mappedBytes() == 0U,
                     "requires relocation data when the PE32+ image is rebased");
    }

    {
        const auto file = makePE32Plus();
        Memory64 memory(0x4000U);
        const PE32PlusLoadOptions options{ kPreferredBase + 0x1001U };
        const auto loaded = loadPE32Plus(file, memory, options);
        ok &= expect(!loaded.valid && memory.mappedBytes() == 0U,
                     "rejects a misaligned requested PE32+ image base");
    }

    {
        const auto file = makeRelocatablePE32Plus();
        Memory64 memory(0x5000U);
        constexpr std::uint64_t relocatedBase = 0x0000000141000000ULL;
        const PE32PlusLoadOptions options{ relocatedBase };
        const auto loaded = loadPE32Plus(file, memory, options);
        std::uint64_t relocatedPointer = 0U;
        ok &= expect(loaded.valid &&
                         loaded.imageBase == relocatedBase &&
                         loaded.entryPoint == relocatedBase + 0x1000U,
                     "maps a relocatable PE32+ image at the requested base");
        ok &= expect(memory.read64(relocatedBase + 0x1010U, relocatedPointer) &&
                         relocatedPointer == relocatedBase + 0x1234U,
                     "applies the PE32+ DIR64 relocation delta");
    }

    {
        const auto file = makeRelocatablePE32Plus();
        Memory64 memory(0x5000U);
        constexpr std::uint64_t lowerBase = 0x000000013F000000ULL;
        const PE32PlusLoadOptions options{ lowerBase };
        const auto loaded = loadPE32Plus(file, memory, options);
        std::uint64_t relocatedPointer = 0U;
        ok &= expect(loaded.valid &&
                         loaded.imageBase == lowerBase &&
                         loaded.entryPoint == lowerBase + 0x1000U,
                     "maps a relocatable PE32+ image below its preferred base");
        ok &= expect(memory.read64(lowerBase + 0x1010U, relocatedPointer) &&
                         relocatedPointer == lowerBase + 0x1234U,
                     "applies a negative PE32+ relocation delta correctly");
    }

    {
        auto file = makeRelocatablePE32Plus();
        writeU16(file, 0x408U, 0x3010U);
        Memory64 memory(0x5000U);
        const PE32PlusLoadOptions options{ kPreferredBase + 0x01000000ULL };
        const auto loaded = loadPE32Plus(file, memory, options);
        ok &= expect(!loaded.valid && memory.mappedBytes() == 0U,
                     "rejects unsupported PE32+ relocation types and rolls back mappings");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
