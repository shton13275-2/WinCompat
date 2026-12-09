#include "wincompat/pe/PEImage.hpp"
#include "wincompat/pe/PEParser.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kPeOffset = 0x80;
constexpr std::size_t kX86OptionalOffset = 0x98;
constexpr std::size_t kX86SectionOffset = kX86OptionalOffset + 0xE0;
constexpr std::size_t kX86DirectoryOffset = kX86OptionalOffset + 96;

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
    writeU32(bytes, 0x3C, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1] = 'E';
    writeU16(bytes, kPeOffset + 4, machine);
    writeU16(bytes, kPeOffset + 6, 1);
    writeU16(bytes, kPeOffset + 20, optionalSize);
    writeU16(bytes, kPeOffset + 22, 0x010F);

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

    auto badDosSignature = x86Bytes;
    badDosSignature[0] = 'N';
    ok &= expect(!wincompat::pe::inspect(badDosSignature).valid,
                 "rejects an invalid DOS signature");

    auto badPeSignature = x86Bytes;
    badPeSignature[kPeOffset] = 'X';
    ok &= expect(!wincompat::pe::inspect(badPeSignature).valid,
                 "rejects an invalid PE signature");

    auto outOfBoundsPeOffset = x86Bytes;
    writeU32(outOfBoundsPeOffset, 0x3C, 0xFFFFFFFFU);
    ok &= expect(!wincompat::pe::inspect(outOfBoundsPeOffset).valid,
                 "rejects an out-of-bounds PE header offset");

    auto unsupportedMachine = x86Bytes;
    writeU16(unsupportedMachine, kPeOffset + 4, 0x01F0);
    ok &= expect(!wincompat::pe::inspect(unsupportedMachine).valid,
                 "rejects an unsupported machine type");

    auto mismatchedMachineAndMagic = x86Bytes;
    writeU16(mismatchedMachineAndMagic, kPeOffset + 4, 0x8664);
    ok &= expect(!wincompat::pe::inspect(mismatchedMachineAndMagic).valid,
                 "rejects inconsistent machine and optional-header types");

    auto unsupportedOptionalMagic = x86Bytes;
    writeU16(unsupportedOptionalMagic, kX86OptionalOffset, 0x0107);
    ok &= expect(!wincompat::pe::inspect(unsupportedOptionalMagic).valid,
                 "rejects an unsupported optional-header magic");

    auto zeroSections = x86Bytes;
    writeU16(zeroSections, kPeOffset + 6, 0);
    ok &= expect(!wincompat::pe::loadMetadata(zeroSections).valid,
                 "rejects an image with no sections");

    auto excessiveSections = x86Bytes;
    writeU16(excessiveSections, kPeOffset + 6, 97);
    ok &= expect(!wincompat::pe::loadMetadata(excessiveSections).valid,
                 "rejects an excessive section count");

    auto shortOptionalHeader = x86Bytes;
    writeU16(shortOptionalHeader, kPeOffset + 20, 0x60);
    ok &= expect(!wincompat::pe::loadMetadata(shortOptionalHeader).valid,
                 "rejects an undersized PE32 optional header");

    auto excessiveDirectoryCount = x86Bytes;
    writeU32(excessiveDirectoryCount, kX86OptionalOffset + 92, 17);
    ok &= expect(!wincompat::pe::loadMetadata(excessiveDirectoryCount).valid,
                 "rejects a data-directory count beyond the optional header");

    auto outOfBoundsDirectory = x86Bytes;
    writeU32(outOfBoundsDirectory, kX86DirectoryOffset + 8, 0x1FF0);
    writeU32(outOfBoundsDirectory, kX86DirectoryOffset + 12, 0x40);
    ok &= expect(!wincompat::pe::loadMetadata(outOfBoundsDirectory).valid,
                 "rejects a data directory outside the image");

    auto outOfBoundsCertificate = x86Bytes;
    writeU32(outOfBoundsCertificate, kX86DirectoryOffset + 4 * 8, 0x3F0);
    writeU32(outOfBoundsCertificate, kX86DirectoryOffset + 4 * 8 + 4, 0x40);
    ok &= expect(!wincompat::pe::loadMetadata(outOfBoundsCertificate).valid,
                 "rejects a certificate table outside the file");

    auto outOfBoundsVirtualSection = x86Bytes;
    writeU32(outOfBoundsVirtualSection, kX86SectionOffset + 12, 0x1FF0);
    writeU32(outOfBoundsVirtualSection, kX86SectionOffset + 8, 0x100);
    ok &= expect(!wincompat::pe::loadMetadata(outOfBoundsVirtualSection).valid,
                 "rejects a section outside the image");

    auto truncatedSection = x86Bytes;
    truncatedSection.resize(0x190);
    const auto truncated =
        wincompat::pe::loadMetadata(truncatedSection);
    ok &= expect(!truncated.valid, "rejects a truncated section table");

    auto outOfBoundsRawData = x86Bytes;
    writeU32(outOfBoundsRawData, kX86SectionOffset + 20, 0x3F0);
    writeU32(outOfBoundsRawData, kX86SectionOffset + 16, 0x40);
    const auto badRawData =
        wincompat::pe::loadMetadata(outOfBoundsRawData);
    ok &= expect(!badRawData.valid,
                 "rejects section data outside the file");

    auto invalidEntryPoint = x86Bytes;
    writeU32(invalidEntryPoint, kX86OptionalOffset + 16, 0x3000);
    const auto badEntryPoint =
        wincompat::pe::loadMetadata(invalidEntryPoint);
    ok &= expect(!badEntryPoint.valid,
                 "rejects an entry point outside the image");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
