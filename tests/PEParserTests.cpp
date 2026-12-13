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

std::vector<std::uint8_t> makePEWithTlsDirectory() {
    auto bytes = makePE(0x014CU, 0x010BU);
    constexpr std::size_t tlsDirectoryEntry =
        kX86DirectoryOffset + 9U * 8U;
    writeU32(bytes, tlsDirectoryEntry, 0x1100U);
    writeU32(bytes, tlsDirectoryEntry + 4U, 24U);

    // IMAGE_TLS_DIRECTORY32 at RVA 0x1100 (file offset 0x300).
    writeU32(bytes, 0x300U, 0x00401140U); // StartAddressOfRawData
    writeU32(bytes, 0x304U, 0x00401144U); // EndAddressOfRawData
    writeU32(bytes, 0x308U, 0x00401144U); // AddressOfIndex
    writeU32(bytes, 0x30CU, 0x00401148U); // AddressOfCallbacks
    writeU32(bytes, 0x310U, 8U);          // SizeOfZeroFill
    writeU32(bytes, 0x314U, 0U);          // Characteristics

    writeU32(bytes, 0x340U, 0x04030201U); // Four-byte initial TLS template
    writeU32(bytes, 0x344U, 0U);          // TLS index storage
    writeU32(bytes, 0x348U, 0x00401020U); // Callback VA
    writeU32(bytes, 0x34CU, 0U);          // Callback array terminator
    return bytes;
}


std::vector<std::uint8_t> makePE64WithTlsDirectory() {
    auto b=makePE(0x8664U,0x020BU);constexpr std::size_t dir=0x98U+112U;
    constexpr std::uint64_t base=0x0000000140000000ULL;
    writeU32(b,dir+9U*8U,0x1100U);writeU32(b,dir+9U*8U+4U,40U);
    writeU64(b,0x300U,base+0x1140U);writeU64(b,0x308U,base+0x1148U);
    writeU64(b,0x310U,base+0x1150U);writeU64(b,0x318U,base+0x1160U);
    writeU32(b,0x320U,12U);writeU32(b,0x324U,0U);
    writeU64(b,0x340U,0x0807060504030201ULL);writeU32(b,0x350U,0U);
    writeU64(b,0x360U,base+0x1020U);writeU64(b,0x368U,0U);return b;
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

    const auto noTls = wincompat::pe::loadTlsDirectory(
        x86Bytes, x86Image.image);
    ok &= expect(noTls.valid && !noTls.present,
                 "accepts a PE32 image without a TLS directory");

    const auto tlsBytes = makePEWithTlsDirectory();
    const auto tlsMetadata = wincompat::pe::loadMetadata(tlsBytes);
    const auto tls = tlsMetadata.valid
        ? wincompat::pe::loadTlsDirectory(tlsBytes, tlsMetadata.image)
        : wincompat::pe::TlsDirectoryResult{};
    ok &= expect(tls.valid && tls.present,
                 "parses a valid PE32 TLS directory");
    if (tls.valid && tls.present) {
        ok &= expect(tls.tls.rawDataRva == 0x1140U &&
                         tls.tls.rawDataSize == 4U &&
                         tls.tls.addressOfIndexRva == 0x1144U &&
                         tls.tls.addressOfCallbacksRva == 0x1148U &&
                         tls.tls.zeroFillSize == 8U,
                     "converts TLS image VAs to RVAs and reads zero-fill metadata");
        ok &= expect(tls.tls.callbackRvas.size() == 1U &&
                         tls.tls.callbackRvas[0] == 0x1020U,
                     "parses the null-terminated executable TLS callback list");
    }


    const auto tls64Bytes=makePE64WithTlsDirectory();
    const auto tls64Meta=wincompat::pe::loadMetadata(tls64Bytes);
    const auto tls64=tls64Meta.valid?wincompat::pe::loadTlsDirectory64(tls64Bytes,tls64Meta.image):wincompat::pe::TlsDirectory64Result{};
    ok &= expect(tls64Meta.valid&&tls64.valid&&tls64.present,"parses a valid PE32+ TLS directory");
    if(tls64.valid&&tls64.present){
        ok &= expect(tls64.tls.rawDataRva==0x1140U&&tls64.tls.rawDataSize==8U&&
            tls64.tls.addressOfIndexRva==0x1150U&&tls64.tls.addressOfCallbacksRva==0x1160U&&
            tls64.tls.zeroFillSize==12U,"converts PE32+ TLS VAs and reads zero-fill metadata");
        ok &= expect(tls64.tls.callbackRvas.size()==1U&&tls64.tls.callbackRvas[0U]==0x1020U,
            "parses the PE32+ null-terminated TLS callback list");
    }
    auto badTls64=tls64Bytes;writeU64(badTls64,0x360U,0x0000000180001020ULL);
    const auto badTls64Meta=wincompat::pe::loadMetadata(badTls64);
    const auto badTls64Result=wincompat::pe::loadTlsDirectory64(badTls64,badTls64Meta.image);
    ok &= expect(badTls64Meta.valid&&!badTls64Result.valid,"rejects a PE32+ TLS callback outside the image");

    auto mismatchedTlsPair = tlsBytes;
    writeU32(mismatchedTlsPair, kX86DirectoryOffset + 9U * 8U, 0U);
    const auto mismatchedTlsMetadata =
        wincompat::pe::loadMetadata(mismatchedTlsPair);
    const auto mismatchedTls = wincompat::pe::loadTlsDirectory(
        mismatchedTlsPair, mismatchedTlsMetadata.image);
    ok &= expect(mismatchedTlsMetadata.valid && !mismatchedTls.valid,
                 "rejects a TLS directory with a mismatched address/size pair");

    auto shortTlsDirectory = tlsBytes;
    writeU32(shortTlsDirectory, kX86DirectoryOffset + 9U * 8U + 4U, 20U);
    const auto shortTlsMetadata = wincompat::pe::loadMetadata(shortTlsDirectory);
    const auto shortTls = wincompat::pe::loadTlsDirectory(
        shortTlsDirectory, shortTlsMetadata.image);
    ok &= expect(shortTlsMetadata.valid && !shortTls.valid,
                 "rejects a truncated IMAGE_TLS_DIRECTORY32");

    auto invalidTlsIndex = tlsBytes;
    writeU32(invalidTlsIndex, 0x308U, 0U);
    const auto invalidTlsIndexMetadata =
        wincompat::pe::loadMetadata(invalidTlsIndex);
    const auto invalidTlsIndexResult = wincompat::pe::loadTlsDirectory(
        invalidTlsIndex, invalidTlsIndexMetadata.image);
    ok &= expect(invalidTlsIndexMetadata.valid &&
                     !invalidTlsIndexResult.valid,
                 "rejects a missing PE32 TLS index address");

    auto nonExecutableTlsCallback = tlsBytes;
    writeU32(nonExecutableTlsCallback, 0x348U, 0x00401F00U);
    const auto badCallbackMetadata =
        wincompat::pe::loadMetadata(nonExecutableTlsCallback);
    const auto badCallback = wincompat::pe::loadTlsDirectory(
        nonExecutableTlsCallback, badCallbackMetadata.image);
    ok &= expect(badCallbackMetadata.valid && !badCallback.valid,
                 "rejects a TLS callback outside executable image sections");

    auto outOfBoundsTlsTemplate = tlsBytes;
    writeU32(outOfBoundsTlsTemplate, 0x300U, 0x00500000U);
    const auto badTemplateMetadata =
        wincompat::pe::loadMetadata(outOfBoundsTlsTemplate);
    const auto badTemplate = wincompat::pe::loadTlsDirectory(
        outOfBoundsTlsTemplate, badTemplateMetadata.image);
    ok &= expect(badTemplateMetadata.valid && !badTemplate.valid,
                 "rejects a TLS initialization template outside the image");

    auto invalidEntryPoint = x86Bytes;
    writeU32(invalidEntryPoint, kX86OptionalOffset + 16, 0x3000);
    const auto badEntryPoint =
        wincompat::pe::loadMetadata(invalidEntryPoint);
    ok &= expect(!badEntryPoint.valid,
                 "rejects an entry point outside the image");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
