#include "wincompat/pe/PEImage.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kPeOffset = 0x80U;
constexpr std::size_t kImportDirectoryOffset32 = 0x98U + 96U + 8U;
constexpr std::size_t kImportDirectoryOffset64 = 0x98U + 112U + 8U;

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

void writeU64(std::vector<std::uint8_t>& data,
              std::size_t offset,
              std::uint64_t value) {
    writeU32(data, offset, static_cast<std::uint32_t>(value));
    writeU32(data, offset + 4U, static_cast<std::uint32_t>(value >> 32U));
}

std::vector<std::uint8_t> makeImportPE(bool is64Bit) {
    const std::size_t optionalSize = is64Bit ? 0xF0U : 0xE0U;
    const std::size_t optionalOffset = 0x98U;
    const std::size_t sectionOffset = optionalOffset + optionalSize;
    std::vector<std::uint8_t> bytes(0x400U, 0U);

    bytes[0] = 'M';
    bytes[1] = 'Z';
    writeU32(bytes, 0x3CU, static_cast<std::uint32_t>(kPeOffset));
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    writeU16(bytes, kPeOffset + 4U, is64Bit ? 0x8664U : 0x014CU);
    writeU16(bytes, kPeOffset + 6U, 1U);
    writeU16(bytes, kPeOffset + 20U,
             static_cast<std::uint16_t>(optionalSize));
    writeU16(bytes, kPeOffset + 22U, 0x010FU);

    writeU16(bytes, optionalOffset, is64Bit ? 0x020BU : 0x010BU);
    writeU32(bytes, optionalOffset + 16U, 0x1000U);
    if (is64Bit) {
        writeU64(bytes, optionalOffset + 24U, 0x0000000140000000ULL);
        writeU32(bytes, optionalOffset + 108U, 16U);
    } else {
        writeU32(bytes, optionalOffset + 28U, 0x00400000U);
        writeU32(bytes, optionalOffset + 92U, 16U);
    }
    writeU32(bytes, optionalOffset + 32U, 0x1000U);
    writeU32(bytes, optionalOffset + 36U, 0x0200U);
    writeU32(bytes, optionalOffset + 56U, 0x2000U);
    writeU32(bytes, optionalOffset + 60U, 0x0200U);

    const auto importDirectoryOffset =
        is64Bit ? kImportDirectoryOffset64 : kImportDirectoryOffset32;
    writeU32(bytes, importDirectoryOffset, 0x1100U);
    writeU32(bytes, importDirectoryOffset + 4U, 40U);

    const std::string sectionName = ".rdata";
    for (std::size_t index = 0; index < sectionName.size(); ++index) {
        bytes[sectionOffset + index] =
            static_cast<std::uint8_t>(sectionName[index]);
    }
    writeU32(bytes, sectionOffset + 8U, 0x0200U);
    writeU32(bytes, sectionOffset + 12U, 0x1000U);
    writeU32(bytes, sectionOffset + 16U, 0x0200U);
    writeU32(bytes, sectionOffset + 20U, 0x0200U);
    writeU32(bytes, sectionOffset + 36U, 0x40000040U);

    // IMAGE_IMPORT_DESCRIPTOR at RVA 0x1100.
    writeU32(bytes, 0x300U, 0x1120U); // OriginalFirstThunk
    writeU32(bytes, 0x30CU, 0x1140U); // Name
    writeU32(bytes, 0x310U, 0x1130U); // FirstThunk
    // Null descriptor at RVA 0x1114 is already zero.

    const std::string moduleName = "KERNEL32.dll";
    for (std::size_t index = 0; index < moduleName.size(); ++index) {
        bytes[0x340U + index] =
            static_cast<std::uint8_t>(moduleName[index]);
    }

    // Lookup table at RVA 0x1120: named import, ordinal import, terminator.
    if (is64Bit) {
        writeU64(bytes, 0x320U, 0x1160U);
        writeU64(bytes, 0x328U, 0x8000000000000007ULL);
        writeU64(bytes, 0x330U, 0U);
    } else {
        writeU32(bytes, 0x320U, 0x1160U);
        writeU32(bytes, 0x324U, 0x80000007U);
        writeU32(bytes, 0x328U, 0U);
    }

    // IMAGE_IMPORT_BY_NAME at RVA 0x1160.
    writeU16(bytes, 0x360U, 3U);
    const std::string functionName = "ExitProcess";
    for (std::size_t index = 0; index < functionName.size(); ++index) {
        bytes[0x362U + index] =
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

    {
        const auto file = makeImportPE(false);
        const auto metadata = wincompat::pe::loadMetadata(file);
        ok &= expect(metadata.valid, "loads PE32 metadata for import parsing");
        if (metadata.valid) {
            const auto imports =
                wincompat::pe::loadImports(file, metadata.image);
            ok &= expect(imports.valid, "parses a PE32 import table");
            ok &= expect(imports.modules.size() == 1U,
                         "finds one imported DLL");
            if (imports.valid && imports.modules.size() == 1U) {
                const auto& module = imports.modules[0];
                ok &= expect(module.name == "KERNEL32.dll",
                             "reads the imported DLL name");
                ok &= expect(module.symbols.size() == 2U,
                             "reads named and ordinal imports");
                if (module.symbols.size() == 2U) {
                    ok &= expect(!module.symbols[0].byOrdinal &&
                                     module.symbols[0].name == "ExitProcess" &&
                                     module.symbols[0].hint == 3U,
                                 "reads import-by-name and hint");
                    ok &= expect(module.symbols[1].byOrdinal &&
                                     module.symbols[1].ordinal == 7U,
                                 "reads import-by-ordinal");
                }
            }
        }
    }

    {
        const auto file = makeImportPE(true);
        const auto metadata = wincompat::pe::loadMetadata(file);
        ok &= expect(metadata.valid, "loads PE32+ metadata for import parsing");
        if (metadata.valid) {
            const auto imports =
                wincompat::pe::loadImports(file, metadata.image);
            ok &= expect(imports.valid, "parses PE32+ 64-bit thunk entries");
            ok &= expect(imports.modules.size() == 1U,
                         "finds the PE32+ imported DLL");
            if (imports.valid && imports.modules.size() == 1U &&
                imports.modules[0].symbols.size() == 2U) {
                ok &= expect(imports.modules[0].symbols[0].name == "ExitProcess",
                             "reads a PE32+ named import");
                ok &= expect(imports.modules[0].symbols[1].byOrdinal &&
                                 imports.modules[0].symbols[1].ordinal == 7U,
                             "reads a PE32+ ordinal import");
            }
        }
    }

    {
        auto file = makeImportPE(false);
        writeU32(file, 0x300U, 0U);
        writeU32(file, 0x330U, 0x1160U);
        writeU32(file, 0x334U, 0x80000007U);
        writeU32(file, 0x338U, 0U);
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && imports.valid &&
                         imports.modules.size() == 1U &&
                         imports.modules[0].lookupTableRva == 0x1130U,
                     "uses FirstThunk when OriginalFirstThunk is absent");
    }

    {
        auto file = makeImportPE(false);
        writeU32(file, kImportDirectoryOffset32, 0U);
        writeU32(file, kImportDirectoryOffset32 + 4U, 0U);
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && imports.valid &&
                         imports.modules.empty(),
                     "accepts an image with no import directory");
    }

    {
        auto file = makeImportPE(false);
        writeU32(file, kImportDirectoryOffset32 + 4U, 20U);
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && !imports.valid,
                     "rejects an import directory without a null descriptor");
    }

    {
        auto file = makeImportPE(false);
        writeU32(file, 0x30CU, 0x1FF0U);
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && !imports.valid,
                     "rejects a module name that is not file-backed");
    }

    {
        auto file = makeImportPE(false);
        writeU32(file, 0x320U, 0x1FF0U);
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && !imports.valid,
                     "rejects an import-by-name RVA outside file-backed data");
    }

    {
        auto file = makeImportPE(false);
        writeU32(file, 0x324U, 0x80010007U);
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && !imports.valid,
                     "rejects ordinal entries with unexpected high bits");
    }

    {
        auto file = makeImportPE(false);
        writeU32(file, kImportDirectoryOffset32, 0U);
        writeU32(file, kImportDirectoryOffset32 + 4U, 40U);
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && !imports.valid,
                     "rejects an import directory with only one field set");
    }

    {
        auto file = makeImportPE(false);
        writeU32(file, 0x300U, 0x1180U);
        for (std::size_t offset = 0x380U; offset + 4U <= 0x400U;
             offset += 4U) {
            writeU32(file, offset, 0x1160U);
        }
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && !imports.valid,
                     "rejects a lookup table without a terminator");
    }

    {
        auto file = makeImportPE(false);
        for (std::size_t offset = 0x362U; offset < 0x400U; ++offset) {
            file[offset] = static_cast<std::uint8_t>('A');
        }
        const auto metadata = wincompat::pe::loadMetadata(file);
        const auto imports =
            wincompat::pe::loadImports(file, metadata.image);
        ok &= expect(metadata.valid && !imports.valid,
                     "rejects an unterminated import-by-name string");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
