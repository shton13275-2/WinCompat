#include "wincompat/pe/PEImage.hpp"
#include "wincompat/pe/PEParser.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

void writeU16(std::vector<std::uint8_t>& data, std::size_t offset,
              std::uint16_t value) {
    data[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    data[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
}

void writeU32(std::vector<std::uint8_t>& data, std::size_t offset,
              std::uint32_t value) {
    for (unsigned int index = 0; index < 4; ++index) {
        data[offset + index] =
            static_cast<std::uint8_t>((value >> (index * 8U)) & 0xFFU);
    }
}

void writeU64(std::vector<std::uint8_t>& data, std::size_t offset,
              std::uint64_t value) {
    writeU32(data, offset, static_cast<std::uint32_t>(value & 0xFFFFFFFFULL));
    writeU32(data, offset + 4,
             static_cast<std::uint32_t>(value >> 32U));
}

std::vector<std::uint8_t> makePE(std::uint16_t machine,
                                 std::uint16_t magic) {
    const bool is64Bit = magic == 0x020B;
    const std::uint16_t optionalSize = is64Bit ? 0xF0 : 0xE0;
    const std::size_t optionalOffset = 0x98;
    const std::size_t sectionOffset = optionalOffset + optionalSize;
    std::vector<std::uint8_t> bytes(0x400, 0);

    bytes[0] = 'M';
    bytes[1] = 'Z';
    writeU32(bytes, 0x3C, 0x80);
    bytes[0x80] = 'P';
    bytes[0x81] = 'E';
    writeU16(bytes, 0x84, machine);
    writeU16(bytes, 0x86, 1);
    writeU16(bytes, 0x94, optionalSize);
    writeU16(bytes, 0x96, 0x010F);

    writeU16(bytes, optionalOffset, magic);
    writeU32(bytes, optionalOffset + 16, 0x1000);
    if (is64Bit) {
        writeU64(bytes, optionalOffset + 24, 0x0000000140000000ULL);
        writeU32(bytes, optionalOffset + 108, 16);
    } else {
        writeU32(bytes, optionalOffset + 28, 0x00400000);
        writeU32(bytes, optionalOffset + 92, 16);
    }
    writeU32(bytes, optionalOffset + 32, 0x1000);
    writeU32(bytes, optionalOffset + 36, 0x200);
    writeU32(bytes, optionalOffset + 56, 0x2000);
    writeU32(bytes, optionalOffset + 60, 0x200);
    const auto directoryOffset = optionalOffset + (is64Bit ? 112 : 96);
    writeU32(bytes, directoryOffset + 8, 0x1100);
    writeU32(bytes, directoryOffset + 12, 0x40);

    const std::string sectionName = ".text";
    for (std::size_t index = 0; index < sectionName.size(); ++index) {
        bytes[sectionOffset + index] =
            static_cast<std::uint8_t>(sectionName[index]);
    }
    writeU32(bytes, sectionOffset + 8, 0x100);
    writeU32(bytes, sectionOffset + 12, 0x1000);
    writeU32(bytes, sectionOffset + 16, 0x200);
    writeU32(bytes, sectionOffset + 20, 0x200);
    writeU32(bytes, sectionOffset + 36, 0x60000020);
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

    const auto x86Bytes = makePE(0x014C, 0x010B);
    const auto x86 = wincompat::pe::inspect(x86Bytes);
    ok &= expect(x86.valid, "recognizes PE32 x86");
    ok &= expect(x86.architecture == wincompat::pe::Architecture::x86,
                 "reports x86");

    const auto x64Bytes = makePE(0x8664, 0x020B);
    const auto x64 = wincompat::pe::inspect(x64Bytes);
    ok &= expect(x64.valid, "recognizes PE32+ x64");
    ok &= expect(x64.architecture == wincompat::pe::Architecture::x64,
                 "reports x64");

    const auto x86Image = wincompat::pe::loadMetadata(x86Bytes);
    ok &= expect(x86Image.valid, "loads PE32 metadata");
    if (x86Image.valid) {
        ok &= expect(x86Image.image.imageBase == 0x00400000,
                     "reads PE32 image base");
        ok &= expect(x86Image.image.entryPointRva == 0x1000,
                     "reads entry point RVA");
        ok &= expect(x86Image.image.sections.size() == 1,
                     "reads section table");
        ok &= expect(x86Image.image.sections[0].name == ".text",
                     "reads section name");
        ok &= expect(x86Image.image.dataDirectories.size() == 16,
                     "reads standard data directories");
    }

    const auto x64Image = wincompat::pe::loadMetadata(x64Bytes);
    ok &= expect(x64Image.valid, "loads PE32+ metadata");
    if (x64Image.valid) {
        ok &= expect(x64Image.image.imageBase == 0x0000000140000000ULL,
                     "reads PE32+ 64-bit image base");
        ok &= expect(x64Image.image.architecture ==
                         wincompat::pe::Architecture::x64,
                     "preserves x64 architecture");
    }

    const std::uint8_t invalidBytes[] = {0, 1, 2, 3};
    const auto invalid = wincompat::pe::loadMetadata(invalidBytes);
    ok &= expect(!invalid.valid, "rejects invalid/truncated input");

    auto truncatedSection = x86Bytes;
    truncatedSection.resize(0x190);
    const auto truncated =
        wincompat::pe::loadMetadata(truncatedSection);
    ok &= expect(!truncated.valid, "rejects a truncated section table");

    auto outOfBoundsRawData = x86Bytes;
    const auto sectionOffset = 0x98 + 0xE0;
    writeU32(outOfBoundsRawData, sectionOffset + 20, 0x3F0);
    writeU32(outOfBoundsRawData, sectionOffset + 16, 0x40);
    const auto badRawData =
        wincompat::pe::loadMetadata(outOfBoundsRawData);
    ok &= expect(!badRawData.valid,
                 "rejects section data outside the file");

    auto invalidEntryPoint = x86Bytes;
    writeU32(invalidEntryPoint, 0x98 + 16, 0x3000);
    const auto badEntryPoint =
        wincompat::pe::loadMetadata(invalidEntryPoint);
    ok &= expect(!badEntryPoint.valid,
                 "rejects an entry point outside the image");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
