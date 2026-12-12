#include "wincompat/pe/PELoader.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kOptionalOffset = 0x98U;
constexpr std::size_t kSectionOffset = kOptionalOffset + 0xE0U;
constexpr std::size_t kRelocationDirectoryOffset =
    kOptionalOffset + 96U + 5U * 8U;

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
    writeU32(bytes, kOptionalOffset + 92U, 0U);

    const std::string name = ".text";
    for (std::size_t index = 0; index < name.size(); ++index) {
        bytes[kSectionOffset + index] =
            static_cast<std::uint8_t>(name[index]);
    }
    writeU32(bytes, kSectionOffset + 8U, 0x0100U);
    writeU32(bytes, kSectionOffset + 12U, 0x1000U);
    writeU32(bytes, kSectionOffset + 16U, 0x0200U);
    writeU32(bytes, kSectionOffset + 20U, 0x0200U);
    writeU32(bytes, kSectionOffset + 36U, 0x60000020U);

    for (std::size_t index = 0; index < 0x200U; ++index) {
        bytes[0x200U + index] =
            static_cast<std::uint8_t>(index & 0xFFU);
    }
    return bytes;
}

std::vector<std::uint8_t> makeRelocatablePE32() {
    auto bytes = makePE32();
    bytes.resize(0x600U, 0U);
    writeU16(bytes, kPeOffset + 6U, 2U);
    writeU32(bytes, kOptionalOffset + 56U, 0x3000U);
    writeU32(bytes, kOptionalOffset + 92U, 16U);

    // The pointer at RVA 0x1010 is adjusted by a HIGHLOW relocation.
    writeU32(bytes, 0x210U, 0x00401234U);
    writeU32(bytes, kRelocationDirectoryOffset, 0x2000U);
    writeU32(bytes, kRelocationDirectoryOffset + 4U, 12U);

    const auto secondSection = kSectionOffset + 40U;
    const std::string relocationName = ".reloc";
    for (std::size_t index = 0; index < relocationName.size(); ++index) {
        bytes[secondSection + index] =
            static_cast<std::uint8_t>(relocationName[index]);
    }
    writeU32(bytes, secondSection + 8U, 0x0100U);
    writeU32(bytes, secondSection + 12U, 0x2000U);
    writeU32(bytes, secondSection + 16U, 0x0200U);
    writeU32(bytes, secondSection + 20U, 0x0400U);
    writeU32(bytes, secondSection + 36U, 0x42000040U);

    // One 4 KiB page block with HIGHLOW at offset 0x10 and ABSOLUTE padding.
    writeU32(bytes, 0x400U, 0x1000U);
    writeU32(bytes, 0x404U, 12U);
    writeU16(bytes, 0x408U, 0x3010U);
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

    {
        auto file = makePE32();
        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        ok &= expect(loaded.valid, "maps a valid PE32 x86 image");
        ok &= expect(loaded.imageBase == 0x00400000U,
                     "reports the preferred image base");
        ok &= expect(loaded.hasEntryPoint &&
                         loaded.entryPoint == 0x00401000U,
                     "converts the entry-point RVA to a guest address");
        ok &= expect(loaded.sections.size() == 1U,
                     "reports the mapped section");

        std::uint8_t headerByte = 0U;
        ok &= expect(memory.read8(0x00400000U, headerByte) &&
                         headerByte == static_cast<std::uint8_t>('M'),
                     "copies PE headers to guest memory");
        ok &= expect(!memory.write8(0x00400000U, 0x5AU),
                     "makes PE headers read-only after copying");

        std::uint8_t sectionByte = 0U;
        ok &= expect(memory.read8(0x00401005U, sectionByte) &&
                         sectionByte == 5U,
                     "copies raw section bytes to their virtual address");
        ok &= expect(memory.canExecute(0x00401000U, 1U),
                     "marks an executable PE section as executable");
        ok &= expect(!memory.canExecute(0x00400000U, 1U),
                     "does not mark headers as executable");
        ok &= expect(!memory.write8(0x00401000U, 0x90U),
                     "does not leave executable sections writable");
    }

    {
        auto file = makePE32();
        writeU32(file, kSectionOffset + 16U, 0U);
        writeU32(file, kSectionOffset + 20U, 0U);
        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        ok &= expect(loaded.valid, "maps a zero-filled virtual section");
        std::uint8_t zero = 0xFFU;
        ok &= expect(memory.read8(0x00401000U, zero) && zero == 0U,
                     "zero-fills section memory without raw file data");
    }

    {
        auto file = makePE32();
        writeU32(file, kSectionOffset + 36U, 0xE0000020U);
        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        ok &= expect(!loaded.valid,
                     "rejects a writable and executable section");
        ok &= expect(memory.mappedBytes() == 0U,
                     "does not map memory for a rejected W+X image");
    }

    {
        auto file = makePE32();
        writeU32(file, kSectionOffset + 36U, 0x40000040U);
        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        ok &= expect(!loaded.valid,
                     "requires a nonzero entry point to be executable");
        ok &= expect(memory.mappedBytes() == 0U,
                     "does not map an image with a non-executable entry point");
    }

    {
        auto file = makePE32();
        wincompat::cpu::Memory32 memory(0x0300U);
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        ok &= expect(!loaded.valid,
                     "rejects an image larger than the guest memory budget");
        ok &= expect(memory.mappedBytes() == 0U &&
                         memory.regionCount() == 0U,
                     "rolls back earlier mappings after an allocation failure");
    }

    {
        auto file = makePE32();
        wincompat::cpu::Memory32 memory(0x4000U);
        ok &= expect(memory.map(0x00401000U, 0x100U),
                     "prepares a conflicting guest mapping");
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        ok &= expect(!loaded.valid,
                     "rejects a section that overlaps existing guest memory");
        ok &= expect(memory.mappedBytes() == 0x100U &&
                         memory.regionCount() == 1U,
                     "rolls back loader mappings but preserves prior memory");
    }

    {
        auto file = makePE32();
        writeU32(file, kOptionalOffset + 28U, 0xFFFFF000U);
        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        ok &= expect(!loaded.valid,
                     "rejects a preferred image range that wraps 32-bit memory");
        ok &= expect(memory.mappedBytes() == 0U,
                     "does not map an overflowing image");
    }

    {
        auto file = makeRelocatablePE32();
        wincompat::cpu::Memory32 memory(0x4000U);
        const wincompat::pe::PE32LoadOptions options{0x00500000U};
        const auto loaded = wincompat::pe::loadPE32(file, memory, options);
        ok &= expect(loaded.valid,
                     "loads a relocatable PE32 image at a requested base");
        ok &= expect(loaded.imageBase == 0x00500000U,
                     "reports the requested image base");
        ok &= expect(loaded.entryPoint == 0x00501000U,
                     "rebases the entry point");
        ok &= expect(loaded.sections.size() == 2U &&
                         loaded.sections[0].base == 0x00501000U &&
                         loaded.sections[1].base == 0x00502000U,
                     "rebases section addresses");
        std::uint32_t relocatedPointer = 0U;
        ok &= expect(memory.read32(0x00501010U, relocatedPointer) &&
                         relocatedPointer == 0x00501234U,
                     "applies the PE32 HIGHLOW base relocation");
        ok &= expect(!memory.write32(0x00501010U, 0U),
                     "restores final section permissions after relocation");
    }

    {
        auto file = makeRelocatablePE32();
        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        std::uint32_t pointer = 0U;
        ok &= expect(loaded.valid &&
                         memory.read32(0x00401010U, pointer) &&
                         pointer == 0x00401234U,
                     "keeps preferred-base pointers unchanged");
    }

    {
        auto file = makePE32();
        wincompat::cpu::Memory32 memory(0x4000U);
        const wincompat::pe::PE32LoadOptions options{0x00500000U};
        const auto loaded = wincompat::pe::loadPE32(file, memory, options);
        ok &= expect(!loaded.valid,
                     "rejects rebasing when the image has no relocation directory");
        ok &= expect(memory.mappedBytes() == 0U,
                     "rolls back mappings when rebasing is unsupported");
    }

    {
        auto file = makeRelocatablePE32();
        writeU16(file, 0x408U, 0x2010U);
        wincompat::cpu::Memory32 memory(0x4000U);
        const wincompat::pe::PE32LoadOptions options{0x00500000U};
        const auto loaded = wincompat::pe::loadPE32(file, memory, options);
        ok &= expect(!loaded.valid,
                     "rejects unsupported relocation types");
        ok &= expect(memory.mappedBytes() == 0U,
                     "rolls back after an unsupported relocation type");
    }

    {
        auto file = makeRelocatablePE32();
        writeU32(file, 0x404U, 11U);
        wincompat::cpu::Memory32 memory(0x4000U);
        const wincompat::pe::PE32LoadOptions options{0x00500000U};
        const auto loaded = wincompat::pe::loadPE32(file, memory, options);
        ok &= expect(!loaded.valid,
                     "rejects malformed relocation block sizes");
        ok &= expect(memory.mappedBytes() == 0U,
                     "rolls back after a malformed relocation block");
    }

    {
        auto file = makeRelocatablePE32();
        writeU32(file, 0x400U, 0x1001U);
        wincompat::cpu::Memory32 memory(0x4000U);
        const wincompat::pe::PE32LoadOptions options{0x00500000U};
        const auto loaded = wincompat::pe::loadPE32(file, memory, options);
        ok &= expect(!loaded.valid,
                     "rejects a relocation block with an unaligned page RVA");
        ok &= expect(memory.mappedBytes() == 0U,
                     "rolls back after an invalid page RVA");
    }

    {
        auto file = makePE32();
        wincompat::cpu::Memory32 memory(0x4000U);
        const wincompat::pe::PE32LoadOptions options{0x00500001U};
        const auto loaded = wincompat::pe::loadPE32(file, memory, options);
        ok &= expect(!loaded.valid,
                     "rejects a requested image base without 64 KiB alignment");
        ok &= expect(memory.mappedBytes() == 0U,
                     "does not map an incorrectly aligned image");
    }

    {
        // The metadata parser recognizes PE32+, but the 32-bit mapper must
        // reject it before reserving any guest address-space regions.
        auto file = makePE32();
        writeU16(file, kPeOffset + 4U, 0x8664U);
        writeU16(file, kOptionalOffset, 0x020BU);

        const auto inspected = wincompat::pe::inspect(file);
        ok &= expect(inspected.valid &&
                         inspected.architecture == wincompat::pe::Architecture::x64,
                     "identifies an AMD64 PE32+ image without treating it as x86");

        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(file, memory);
        ok &= expect(!loaded.valid,
                     "does not pass a PE32+ image to the PE32 address-space mapper");
        ok &= expect(memory.mappedBytes() == 0U &&
                         memory.regionCount() == 0U,
                     "rejects PE32+ before changing the 32-bit guest memory map");
    }

    {
        const std::vector<std::uint8_t> invalidFile{0U, 1U, 2U, 3U};
        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(invalidFile, memory);
        ok &= expect(!loaded.valid, "rejects malformed PE input");
        ok &= expect(memory.mappedBytes() == 0U,
                     "does not allocate memory for malformed input");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
