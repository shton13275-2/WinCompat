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
        const std::vector<std::uint8_t> invalidFile{0U, 1U, 2U, 3U};
        wincompat::cpu::Memory32 memory(0x4000U);
        const auto loaded = wincompat::pe::loadPE32(invalidFile, memory);
        ok &= expect(!loaded.valid, "rejects malformed PE input");
        ok &= expect(memory.mappedBytes() == 0U,
                     "does not allocate memory for malformed input");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
