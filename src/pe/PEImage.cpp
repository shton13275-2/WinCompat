#include "wincompat/pe/PEImage.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace wincompat::pe {
namespace {

constexpr std::size_t kCoffHeaderSize = 20;
constexpr std::size_t kSectionHeaderSize = 40;
constexpr std::uint16_t kMaximumSectionCount = 96;
constexpr std::size_t kStandardDirectoryCount = 16;
constexpr std::size_t kImportDirectoryIndex = 1U;
constexpr std::size_t kTlsDirectoryIndex = 9U;
constexpr std::size_t kTlsDirectory32Size = 24U;
constexpr std::size_t kMaximumTlsCallbacks = 64U;
constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
constexpr std::size_t kImportDescriptorSize = 20U;
constexpr std::size_t kMaximumImportModules = 1024U;
constexpr std::size_t kMaximumImportSymbolsPerModule = 4096U;
constexpr std::size_t kMaximumTotalImportSymbols = 16384U;
constexpr std::size_t kMaximumImportStringLength = 1024U;

[[nodiscard]] bool hasRange(std::span<const std::uint8_t> bytes,
                            std::size_t offset,
                            std::size_t length) {
    return offset <= bytes.size() && length <= bytes.size() - offset;
}

[[nodiscard]] std::uint16_t readU16(std::span<const std::uint8_t> bytes,
                                    std::size_t offset) {
    return static_cast<std::uint16_t>(bytes[offset]) |
           static_cast<std::uint16_t>(
               static_cast<std::uint16_t>(bytes[offset + 1]) << 8U);
}

[[nodiscard]] std::uint32_t readU32(std::span<const std::uint8_t> bytes,
                                    std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3]) << 24U);
}

[[nodiscard]] std::uint64_t readU64(std::span<const std::uint8_t> bytes,
                                    std::size_t offset) {
    return static_cast<std::uint64_t>(readU32(bytes, offset)) |
           (static_cast<std::uint64_t>(readU32(bytes, offset + 4)) << 32U);
}

[[nodiscard]] ImageMetadataResult failure(const char* message) {
    ImageMetadataResult result{};
    result.error = message;
    return result;
}

[[nodiscard]] ImportTableResult importFailure(const char* message) {
    ImportTableResult result{};
    result.error = message;
    return result;
}

[[nodiscard]] bool rvaToFileOffset(
    std::span<const std::uint8_t> bytes,
    const ImageMetadata& image,
    std::uint32_t rva,
    std::size_t length,
    std::size_t& fileOffset) {
    const auto rvaEnd =
        static_cast<std::uint64_t>(rva) + static_cast<std::uint64_t>(length);
    if (length == 0U || rvaEnd > image.sizeOfImage) {
        return false;
    }

    if (rva < image.sizeOfHeaders) {
        if (rvaEnd > image.sizeOfHeaders) {
            return false;
        }
        const auto candidate = static_cast<std::size_t>(rva);
        if (!hasRange(bytes, candidate, length)) {
            return false;
        }
        fileOffset = candidate;
        return true;
    }

    bool found = false;
    std::size_t candidateOffset = 0U;
    for (const auto& section : image.sections) {
        if (rva < section.virtualAddress) {
            continue;
        }
        const auto delta =
            static_cast<std::uint64_t>(rva - section.virtualAddress);
        if (delta >= section.rawDataSize ||
            static_cast<std::uint64_t>(length) >
                static_cast<std::uint64_t>(section.rawDataSize) - delta) {
            continue;
        }

        const auto candidate =
            static_cast<std::uint64_t>(section.rawDataOffset) + delta;
        if (candidate > static_cast<std::uint64_t>(bytes.size()) ||
            !hasRange(bytes, static_cast<std::size_t>(candidate), length) ||
            found) {
            return false;
        }
        candidateOffset = static_cast<std::size_t>(candidate);
        found = true;
    }

    if (!found) {
        return false;
    }
    fileOffset = candidateOffset;
    return true;
}

[[nodiscard]] bool readRvaU16(std::span<const std::uint8_t> bytes,
                              const ImageMetadata& image,
                              std::uint32_t rva,
                              std::uint16_t& value) {
    std::size_t offset = 0U;
    if (!rvaToFileOffset(bytes, image, rva, 2U, offset)) {
        return false;
    }
    value = readU16(bytes, offset);
    return true;
}

[[nodiscard]] bool readRvaU32(std::span<const std::uint8_t> bytes,
                              const ImageMetadata& image,
                              std::uint32_t rva,
                              std::uint32_t& value) {
    std::size_t offset = 0U;
    if (!rvaToFileOffset(bytes, image, rva, 4U, offset)) {
        return false;
    }
    value = readU32(bytes, offset);
    return true;
}

[[nodiscard]] bool readRvaU64(std::span<const std::uint8_t> bytes,
                              const ImageMetadata& image,
                              std::uint32_t rva,
                              std::uint64_t& value) {
    std::size_t offset = 0U;
    if (!rvaToFileOffset(bytes, image, rva, 8U, offset)) {
        return false;
    }
    value = readU64(bytes, offset);
    return true;
}

[[nodiscard]] bool readRvaString(std::span<const std::uint8_t> bytes,
                                 const ImageMetadata& image,
                                 std::uint32_t rva,
                                 std::string& value) {
    value.clear();
    for (std::size_t index = 0; index < kMaximumImportStringLength; ++index) {
        const auto currentRva =
            static_cast<std::uint64_t>(rva) + index;
        if (currentRva > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        std::size_t offset = 0U;
        if (!rvaToFileOffset(bytes, image,
                             static_cast<std::uint32_t>(currentRva),
                             1U, offset)) {
            return false;
        }
        const auto character = bytes[offset];
        if (character == 0U) {
            return !value.empty();
        }
        value.push_back(static_cast<char>(character));
    }
    return false;
}

[[nodiscard]] bool readImportThunks(
    std::span<const std::uint8_t> bytes,
    const ImageMetadata& image,
    std::uint32_t lookupTableRva,
    ImportedModule& module,
    std::size_t& totalSymbolCount,
    const char*& error) {
    const bool is64Bit = image.architecture == Architecture::x64;
    const std::uint32_t entrySize = is64Bit ? 8U : 4U;
    const std::uint64_t ordinalFlag =
        std::uint64_t{1} << (entrySize * 8U - 1U);
    bool terminated = false;

    for (std::size_t index = 0;
         index < kMaximumImportSymbolsPerModule; ++index) {
        const auto entryRva64 =
            static_cast<std::uint64_t>(lookupTableRva) +
            static_cast<std::uint64_t>(index) * entrySize;
        if (entryRva64 > std::numeric_limits<std::uint32_t>::max()) {
            error = "Import lookup table exceeds the 32-bit RVA space";
            return false;
        }

        std::uint64_t value = 0U;
        if (is64Bit) {
            if (!readRvaU64(bytes, image,
                            static_cast<std::uint32_t>(entryRva64), value)) {
                error = "Import lookup table is not fully file-backed";
                return false;
            }
        } else {
            std::uint32_t value32 = 0U;
            if (!readRvaU32(bytes, image,
                            static_cast<std::uint32_t>(entryRva64), value32)) {
                error = "Import lookup table is not fully file-backed";
                return false;
            }
            value = value32;
        }

        if (value == 0U) {
            terminated = true;
            break;
        }

        ImportedSymbol symbol{};
        if ((value & ordinalFlag) != 0U) {
            if ((value & ~(ordinalFlag | 0xFFFFULL)) != 0U) {
                error = "Import ordinal entry contains unsupported bits";
                return false;
            }
            symbol.byOrdinal = true;
            symbol.ordinal = static_cast<std::uint16_t>(value & 0xFFFFU);
            if (symbol.ordinal == 0U) {
                error = "Import ordinal must be nonzero";
                return false;
            }
        } else {
            if (value > std::numeric_limits<std::uint32_t>::max() ||
                value + 2U >
                    std::numeric_limits<std::uint32_t>::max()) {
                error = "Import-by-name RVA exceeds the 32-bit address space";
                return false;
            }
            const auto nameRva = static_cast<std::uint32_t>(value);
            if (!readRvaU16(bytes, image, nameRva, symbol.hint)) {
                error = "Import-by-name hint is not file-backed";
                return false;
            }
            if (!readRvaString(bytes, image, nameRva + 2U, symbol.name)) {
                error = "Import-by-name string is invalid or unterminated";
                return false;
            }
        }
        if (totalSymbolCount >= kMaximumTotalImportSymbols) {
            error = "Total import symbol count exceeds the supported limit";
            return false;
        }
        module.symbols.push_back(std::move(symbol));
        ++totalSymbolCount;
    }

    if (!terminated) {
        error = "Import lookup table has no terminator or exceeds the symbol limit";
        return false;
    }
    return true;
}

} // namespace

ImageMetadataResult loadMetadata(std::span<const std::uint8_t> bytes) {
    const auto parsed = inspect(bytes);
    if (!parsed.valid) {
        return failure(parsed.error.c_str());
    }

    const auto peOffset = static_cast<std::size_t>(readU32(bytes, 0x3C));
    if (!hasRange(bytes, peOffset, kCoffHeaderSize + 4)) {
        return failure("Truncated COFF or optional header");
    }

    const auto sectionCount = readU16(bytes, peOffset + 6);
    const auto optionalHeaderSize = readU16(bytes, peOffset + 20);
    const auto optionalOffset = peOffset + 4 + kCoffHeaderSize;

    if (sectionCount == 0 || sectionCount > kMaximumSectionCount) {
        return failure("Invalid section count");
    }
    if (!hasRange(bytes, optionalOffset, optionalHeaderSize)) {
        return failure("Truncated optional header");
    }

    const bool is64Bit = parsed.architecture == Architecture::x64;
    const std::size_t minimumOptionalSize = is64Bit ? 112U : 96U;
    const std::size_t imageBaseOffset = is64Bit ? 24U : 28U;
    const std::size_t imageBaseSize = is64Bit ? 8U : 4U;
    const std::size_t directoryCountOffset = is64Bit ? 108U : 92U;
    const std::size_t directoryTableOffset = is64Bit ? 112U : 96U;

    if (optionalHeaderSize < minimumOptionalSize ||
        !hasRange(bytes, optionalOffset, minimumOptionalSize)) {
        return failure("Optional header is too small for its PE format");
    }

    ImageMetadata image{};
    image.architecture = parsed.architecture;
    image.machine = parsed.machine;
    image.fileCharacteristics = readU16(bytes, peOffset + 22);
    image.entryPointRva = readU32(bytes, optionalOffset + 16);
    image.imageBase = imageBaseSize == 8
                          ? readU64(bytes, optionalOffset + imageBaseOffset)
                          : readU32(bytes, optionalOffset + imageBaseOffset);
    image.sectionAlignment = readU32(bytes, optionalOffset + 32);
    image.fileAlignment = readU32(bytes, optionalOffset + 36);
    image.sizeOfImage = readU32(bytes, optionalOffset + 56);
    image.sizeOfHeaders = readU32(bytes, optionalOffset + 60);

    if (image.sectionAlignment == 0 || image.fileAlignment == 0 ||
        image.sizeOfImage == 0 || image.sizeOfHeaders == 0) {
        return failure("Invalid image size or alignment fields");
    }
    if (image.sizeOfHeaders > bytes.size() ||
        image.sizeOfHeaders > image.sizeOfImage) {
        return failure("Header size exceeds file or image bounds");
    }
    if (image.entryPointRva != 0 &&
        image.entryPointRva >= image.sizeOfImage) {
        return failure("Entry point is outside the image");
    }

    const auto directoryCount =
        readU32(bytes, optionalOffset + directoryCountOffset);
    const auto availableDirectoryCount =
        (static_cast<std::size_t>(optionalHeaderSize) - directoryTableOffset) / 8U;
    if (directoryCount > availableDirectoryCount) {
        return failure("Data directory table exceeds optional header");
    }

    const auto directoriesToRead =
        std::min<std::size_t>(directoryCount, kStandardDirectoryCount);
    image.dataDirectories.reserve(directoriesToRead);
    for (std::size_t index = 0; index < directoriesToRead; ++index) {
        const auto offset = optionalOffset + directoryTableOffset + index * 8U;
        const DataDirectory directory{readU32(bytes, offset),
                                      readU32(bytes, offset + 4)};
        if (directory.address != 0 && directory.size != 0) {
            if (index == 4U) {
                // The certificate-table address is a file offset, not an RVA.
                if (!hasRange(bytes, directory.address, directory.size)) {
                    return failure("Certificate directory exceeds file bounds");
                }
            } else if (directory.address >= image.sizeOfImage ||
                       directory.size > image.sizeOfImage - directory.address) {
                return failure("Data directory exceeds image bounds");
            }
        }
        image.dataDirectories.push_back(directory);
    }

    const auto sectionTableOffset = optionalOffset + optionalHeaderSize;
    const auto sectionTableSize =
        static_cast<std::size_t>(sectionCount) * kSectionHeaderSize;
    if (!hasRange(bytes, sectionTableOffset, sectionTableSize)) {
        return failure("Truncated section table");
    }
    const auto sectionTableEnd = sectionTableOffset + sectionTableSize;
    if (sectionTableEnd > image.sizeOfHeaders) {
        return failure("Section table extends beyond SizeOfHeaders");
    }

    image.sections.reserve(sectionCount);
    for (std::size_t index = 0; index < sectionCount; ++index) {
        const auto offset = sectionTableOffset + index * kSectionHeaderSize;
        std::size_t nameLength = 0;
        while (nameLength < 8U && bytes[offset + nameLength] != 0) {
            ++nameLength;
        }

        Section section{};
        section.name.assign(
            reinterpret_cast<const char*>(bytes.data() + offset), nameLength);
        section.virtualSize = readU32(bytes, offset + 8);
        section.virtualAddress = readU32(bytes, offset + 12);
        section.rawDataSize = readU32(bytes, offset + 16);
        section.rawDataOffset = readU32(bytes, offset + 20);
        section.characteristics = readU32(bytes, offset + 36);

        if (section.rawDataSize != 0) {
            if (section.rawDataOffset < image.sizeOfHeaders ||
                !hasRange(bytes, section.rawDataOffset, section.rawDataSize)) {
                return failure("Section raw data exceeds file bounds");
            }
        }

        const auto virtualSpan =
            std::max(section.virtualSize, section.rawDataSize);
        const auto virtualEnd =
            static_cast<std::uint64_t>(section.virtualAddress) + virtualSpan;
        if (virtualSpan != 0 && virtualEnd > image.sizeOfImage) {
            return failure("Section virtual range exceeds image bounds");
        }

        image.sections.push_back(std::move(section));
    }

    ImageMetadataResult result{};
    result.valid = true;
    result.image = std::move(image);
    return result;
}

ImportTableResult loadImports(std::span<const std::uint8_t> bytes,
                              const ImageMetadata& image) {
    if (image.architecture != Architecture::x86 &&
        image.architecture != Architecture::x64) {
        return importFailure("Unsupported image architecture for import parsing");
    }
    if (image.dataDirectories.size() <= kImportDirectoryIndex) {
        ImportTableResult result{};
        result.valid = true;
        return result;
    }

    const auto directory = image.dataDirectories[kImportDirectoryIndex];
    if ((directory.address == 0U) != (directory.size == 0U)) {
        return importFailure("Import directory has an invalid address/size pair");
    }
    if (directory.address == 0U) {
        ImportTableResult result{};
        result.valid = true;
        return result;
    }
    if (static_cast<std::uint64_t>(directory.address) + directory.size >
        image.sizeOfImage) {
        return importFailure("Import directory exceeds SizeOfImage");
    }
    if (directory.size < kImportDescriptorSize) {
        return importFailure("Import directory is too small for a descriptor");
    }

    ImportTableResult result{};
    const auto descriptorCountLimit =
        static_cast<std::size_t>(directory.size) / kImportDescriptorSize;
    bool foundTerminator = false;
    std::size_t totalSymbolCount = 0U;

    for (std::size_t descriptorIndex = 0;
         descriptorIndex < descriptorCountLimit; ++descriptorIndex) {
        if (result.modules.size() >= kMaximumImportModules) {
            return importFailure("Import module count exceeds the supported limit");
        }

        const auto descriptorRva64 =
            static_cast<std::uint64_t>(directory.address) +
            descriptorIndex * kImportDescriptorSize;
        if (descriptorRva64 > std::numeric_limits<std::uint32_t>::max()) {
            return importFailure("Import descriptor RVA exceeds 32-bit space");
        }
        const auto descriptorRva =
            static_cast<std::uint32_t>(descriptorRva64);
        std::uint32_t originalFirstThunk = 0U;
        std::uint32_t timeDateStamp = 0U;
        std::uint32_t forwarderChain = 0U;
        std::uint32_t nameRva = 0U;
        std::uint32_t firstThunk = 0U;
        if (!readRvaU32(bytes, image, descriptorRva, originalFirstThunk) ||
            !readRvaU32(bytes, image, descriptorRva + 4U, timeDateStamp) ||
            !readRvaU32(bytes, image, descriptorRva + 8U, forwarderChain) ||
            !readRvaU32(bytes, image, descriptorRva + 12U, nameRva) ||
            !readRvaU32(bytes, image, descriptorRva + 16U, firstThunk)) {
            return importFailure("Import descriptor is not fully file-backed");
        }

        if (originalFirstThunk == 0U && timeDateStamp == 0U &&
            forwarderChain == 0U && nameRva == 0U && firstThunk == 0U) {
            foundTerminator = true;
            break;
        }
        if (nameRva == 0U || firstThunk == 0U ||
            nameRva >= image.sizeOfImage ||
            firstThunk >= image.sizeOfImage) {
            return importFailure("Import descriptor contains an invalid RVA");
        }

        ImportedModule module{};
        if (!readRvaString(bytes, image, nameRva, module.name)) {
            return importFailure("Imported module name is invalid or unterminated");
        }
        module.lookupTableRva =
            originalFirstThunk == 0U ? firstThunk : originalFirstThunk;
        module.addressTableRva = firstThunk;
        if (module.lookupTableRva >= image.sizeOfImage) {
            return importFailure("Import lookup table RVA exceeds SizeOfImage");
        }

        const char* thunkError = nullptr;
        if (!readImportThunks(bytes, image, module.lookupTableRva,
                              module, totalSymbolCount, thunkError)) {
            return importFailure(thunkError);
        }
        result.modules.push_back(std::move(module));
    }

    if (!foundTerminator) {
        return importFailure("Import descriptor table has no null terminator");
    }
    result.valid = true;
    return result;
}


ExportTableResult loadExports(std::span<const std::uint8_t> bytes,
                              const ImageMetadata& image) {
    constexpr std::size_t kExportDirectoryIndex = 0U;
    constexpr std::size_t kExportDirectorySize = 40U;
    constexpr std::uint32_t kMaximumExportFunctions = 32768U;
    constexpr std::uint32_t kMaximumExportNames = 32768U;

    const auto failure = [](const char* message) {
        ExportTableResult result{};
        result.error = message;
        return result;
    };

    if (image.dataDirectories.size() <= kExportDirectoryIndex) {
        ExportTableResult result{};
        result.valid = true;
        return result;
    }

    const auto directory = image.dataDirectories[kExportDirectoryIndex];
    if ((directory.address == 0U) != (directory.size == 0U)) {
        return failure("Export directory has an invalid address/size pair");
    }
    if (directory.address == 0U) {
        ExportTableResult result{};
        result.valid = true;
        return result;
    }
    if (directory.size < kExportDirectorySize ||
        static_cast<std::uint64_t>(directory.address) + directory.size >
            image.sizeOfImage) {
        return failure("Export directory exceeds image bounds");
    }

    std::uint32_t nameRva = 0U;
    std::uint32_t ordinalBase = 0U;
    std::uint32_t functionCount = 0U;
    std::uint32_t nameCount = 0U;
    std::uint32_t functionsRva = 0U;
    std::uint32_t namesRva = 0U;
    std::uint32_t nameOrdinalsRva = 0U;
    if (!readRvaU32(bytes, image, directory.address + 12U, nameRva) ||
        !readRvaU32(bytes, image, directory.address + 16U, ordinalBase) ||
        !readRvaU32(bytes, image, directory.address + 20U, functionCount) ||
        !readRvaU32(bytes, image, directory.address + 24U, nameCount) ||
        !readRvaU32(bytes, image, directory.address + 28U, functionsRva) ||
        !readRvaU32(bytes, image, directory.address + 32U, namesRva) ||
        !readRvaU32(bytes, image, directory.address + 36U, nameOrdinalsRva)) {
        return failure("Export directory is not fully file-backed");
    }

    if (functionCount > kMaximumExportFunctions ||
        nameCount > kMaximumExportNames ||
        (functionCount != 0U && functionsRva == 0U) ||
        (nameCount != 0U && (namesRva == 0U || nameOrdinalsRva == 0U)) ||
        static_cast<std::uint64_t>(ordinalBase) + functionCount >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        return failure("Export table counts or RVAs are invalid");
    }

    ExportTableResult result{};
    if (nameRva != 0U && !readRvaString(bytes, image, nameRva,
                                        result.moduleName)) {
        return failure("Export module name is invalid or unterminated");
    }

    std::vector<std::vector<std::string>> namesByIndex;
    try {
        namesByIndex.resize(functionCount);
    } catch (...) {
        return failure("Could not allocate export-name table");
    }

    if (nameCount != 0U) {
        const auto nameArrayBytes =
            static_cast<std::uint64_t>(nameCount) * 4ULL;
        const auto ordinalArrayBytes =
            static_cast<std::uint64_t>(nameCount) * 2ULL;
        if (nameArrayBytes > std::numeric_limits<std::size_t>::max() ||
            ordinalArrayBytes > std::numeric_limits<std::size_t>::max()) {
            return failure("Export name arrays exceed host size limits");
        }
        std::size_t ignoredOffset = 0U;
        if (!rvaToFileOffset(bytes, image, namesRva,
                             static_cast<std::size_t>(nameArrayBytes),
                             ignoredOffset) ||
            !rvaToFileOffset(bytes, image, nameOrdinalsRva,
                             static_cast<std::size_t>(ordinalArrayBytes),
                             ignoredOffset)) {
            return failure("Export name arrays are not fully file-backed");
        }

        for (std::uint32_t index = 0U; index < nameCount; ++index) {
            std::uint32_t exportNameRva = 0U;
            std::uint16_t ordinalIndex = 0U;
            const auto nameEntryRva =
                static_cast<std::uint64_t>(namesRva) +
                static_cast<std::uint64_t>(index) * 4ULL;
            const auto ordinalEntryRva =
                static_cast<std::uint64_t>(nameOrdinalsRva) +
                static_cast<std::uint64_t>(index) * 2ULL;
            if (nameEntryRva > std::numeric_limits<std::uint32_t>::max() ||
                ordinalEntryRva > std::numeric_limits<std::uint32_t>::max() ||
                !readRvaU32(bytes, image,
                            static_cast<std::uint32_t>(nameEntryRva),
                            exportNameRva) ||
                !readRvaU16(bytes, image,
                            static_cast<std::uint32_t>(ordinalEntryRva),
                            ordinalIndex) ||
                ordinalIndex >= functionCount) {
                return failure("Export name entry contains an invalid ordinal index");
            }
            std::string exportName;
            if (!readRvaString(bytes, image, exportNameRva, exportName)) {
                return failure("Export name is invalid or unterminated");
            }
            namesByIndex[ordinalIndex].push_back(std::move(exportName));
        }
    }

    if (functionCount != 0U) {
        const auto functionArrayBytes =
            static_cast<std::uint64_t>(functionCount) * 4ULL;
        if (functionArrayBytes > std::numeric_limits<std::size_t>::max()) {
            return failure("Export function array exceeds host size limits");
        }
        std::size_t ignoredOffset = 0U;
        if (!rvaToFileOffset(bytes, image, functionsRva,
                             static_cast<std::size_t>(functionArrayBytes),
                             ignoredOffset)) {
            return failure("Export function array is not fully file-backed");
        }
    }

    const auto directoryEnd =
        static_cast<std::uint64_t>(directory.address) + directory.size;
    try {
        result.symbols.reserve(functionCount);
        for (std::uint32_t index = 0U; index < functionCount; ++index) {
            std::uint32_t functionRva = 0U;
            const auto entryRva =
                static_cast<std::uint64_t>(functionsRva) +
                static_cast<std::uint64_t>(index) * 4ULL;
            if (entryRva > std::numeric_limits<std::uint32_t>::max() ||
                !readRvaU32(bytes, image,
                            static_cast<std::uint32_t>(entryRva),
                            functionRva)) {
                return failure("Export function entry is invalid");
            }
            if (functionRva == 0U) {
                continue;
            }
            if (functionRva >= image.sizeOfImage) {
                return failure("Export function RVA exceeds SizeOfImage");
            }

            ExportedSymbol symbol{};
            symbol.ordinal = ordinalBase + index;
            symbol.names = std::move(namesByIndex[index]);
            symbol.functionRva = functionRva;
            const auto functionRva64 =
                static_cast<std::uint64_t>(functionRva);
            if (functionRva64 >= directory.address &&
                functionRva64 < directoryEnd) {
                symbol.forwarded = true;
                if (!readRvaString(bytes, image, functionRva,
                                   symbol.forwarder)) {
                    return failure("Forwarded export string is invalid");
                }
            }
            result.symbols.push_back(std::move(symbol));
        }
    } catch (...) {
        return failure("Could not allocate parsed export symbols");
    }

    result.valid = true;
    return result;
}


TlsDirectoryResult loadTlsDirectory(
    std::span<const std::uint8_t> bytes,
    const ImageMetadata& image) {
    const auto failure = [](const char* message) {
        TlsDirectoryResult result{};
        result.error = message;
        return result;
    };

    if (image.dataDirectories.size() <= kTlsDirectoryIndex) {
        TlsDirectoryResult result{};
        result.valid = true;
        return result;
    }

    const auto directory = image.dataDirectories[kTlsDirectoryIndex];
    if ((directory.address == 0U) != (directory.size == 0U)) {
        return failure("TLS directory has an invalid address/size pair");
    }
    if (directory.address == 0U) {
        TlsDirectoryResult result{};
        result.valid = true;
        return result;
    }
    if (image.architecture != Architecture::x86 ||
        image.imageBase > std::numeric_limits<std::uint32_t>::max()) {
        return failure("Static TLS parsing currently supports PE32 x86 only");
    }
    if (directory.size < kTlsDirectory32Size ||
        static_cast<std::uint64_t>(directory.address) +
                kTlsDirectory32Size >
            image.sizeOfImage) {
        return failure("PE32 TLS directory is truncated or outside the image");
    }

    std::uint32_t startAddressOfRawData = 0U;
    std::uint32_t endAddressOfRawData = 0U;
    std::uint32_t addressOfIndex = 0U;
    std::uint32_t addressOfCallbacks = 0U;
    std::uint32_t zeroFillSize = 0U;
    std::uint32_t characteristics = 0U;
    if (!readRvaU32(bytes, image, directory.address,
                    startAddressOfRawData) ||
        !readRvaU32(bytes, image, directory.address + 4U,
                    endAddressOfRawData) ||
        !readRvaU32(bytes, image, directory.address + 8U,
                    addressOfIndex) ||
        !readRvaU32(bytes, image, directory.address + 12U,
                    addressOfCallbacks) ||
        !readRvaU32(bytes, image, directory.address + 16U,
                    zeroFillSize) ||
        !readRvaU32(bytes, image, directory.address + 20U,
                    characteristics)) {
        return failure("PE32 TLS directory is not fully file-backed");
    }

    const auto imageBase = static_cast<std::uint64_t>(image.imageBase);
    const auto imageEnd = imageBase + image.sizeOfImage;
    const auto vaToRva = [imageBase, imageEnd](
        std::uint32_t va,
        std::uint32_t requiredBytes,
        std::uint32_t& rva) {
        if (va == 0U || static_cast<std::uint64_t>(va) < imageBase ||
            static_cast<std::uint64_t>(va) > imageEnd) {
            return false;
        }
        const auto candidate = static_cast<std::uint64_t>(va) - imageBase;
        if (candidate >= std::numeric_limits<std::uint32_t>::max() ||
            candidate + requiredBytes > imageEnd - imageBase) {
            return false;
        }
        rva = static_cast<std::uint32_t>(candidate);
        return true;
    };

    TlsDirectoryResult result{};
    result.present = true;
    result.tls.zeroFillSize = zeroFillSize;
    result.tls.characteristics = characteristics;

    if ((startAddressOfRawData == 0U) != (endAddressOfRawData == 0U) ||
        (startAddressOfRawData != 0U &&
         endAddressOfRawData < startAddressOfRawData)) {
        return failure("PE32 TLS raw-data VA range is invalid");
    }
    if (startAddressOfRawData != 0U) {
        const auto rawSize64 =
            static_cast<std::uint64_t>(endAddressOfRawData) -
            startAddressOfRawData;
        if (rawSize64 > std::numeric_limits<std::uint32_t>::max() ||
            !vaToRva(startAddressOfRawData,
                     static_cast<std::uint32_t>(rawSize64),
                     result.tls.rawDataRva)) {
            return failure("PE32 TLS raw-data range is outside the image");
        }
        result.tls.rawDataSize = static_cast<std::uint32_t>(rawSize64);
        if (result.tls.rawDataSize != 0U) {
            std::size_t rawOffset = 0U;
            if (!rvaToFileOffset(
                    bytes, image, result.tls.rawDataRva,
                    result.tls.rawDataSize, rawOffset)) {
                return failure("PE32 TLS raw-data template is not file-backed");
            }
        }
    }

    if (addressOfIndex == 0U ||
        !vaToRva(addressOfIndex, 4U, result.tls.addressOfIndexRva)) {
        return failure("PE32 TLS AddressOfIndex is invalid");
    }
    std::size_t indexOffset = 0U;
    if (!rvaToFileOffset(
            bytes, image, result.tls.addressOfIndexRva, 4U, indexOffset)) {
        return failure("PE32 TLS index storage is not file-backed");
    }
    if ((result.tls.addressOfIndexRva & 3U) != 0U) {
        return failure("PE32 TLS index storage is not DWORD-aligned");
    }

    if (addressOfCallbacks != 0U) {
        if (!vaToRva(addressOfCallbacks, 4U,
                     result.tls.addressOfCallbacksRva) ||
            (result.tls.addressOfCallbacksRva & 3U) != 0U) {
            return failure("PE32 TLS callback-array address is invalid");
        }
        bool terminated = false;
        try {
            result.tls.callbackRvas.reserve(4U);
        } catch (...) {
            return failure("Could not allocate the PE32 TLS callback list");
        }
        for (std::size_t index = 0U;
             index < kMaximumTlsCallbacks; ++index) {
            const auto entryRva64 =
                static_cast<std::uint64_t>(
                    result.tls.addressOfCallbacksRva) +
                index * 4U;
            if (entryRva64 > std::numeric_limits<std::uint32_t>::max()) {
                return failure("PE32 TLS callback array exceeds RVA space");
            }
            std::uint32_t callbackVa = 0U;
            if (!readRvaU32(
                    bytes, image,
                    static_cast<std::uint32_t>(entryRva64), callbackVa)) {
                return failure("PE32 TLS callback array is not file-backed");
            }
            if (callbackVa == 0U) {
                terminated = true;
                break;
            }

            std::uint32_t callbackRva = 0U;
            if (!vaToRva(callbackVa, 1U, callbackRva)) {
                return failure("PE32 TLS callback VA is outside the image");
            }
            const auto executableSection = std::find_if(
                image.sections.begin(), image.sections.end(),
                [callbackRva](const Section& section) {
                    const auto span =
                        std::max(section.virtualSize, section.rawDataSize);
                    return (section.characteristics & kSectionMemExecute) != 0U &&
                        callbackRva >= section.virtualAddress &&
                        static_cast<std::uint64_t>(callbackRva) <
                            static_cast<std::uint64_t>(
                                section.virtualAddress) + span;
                });
            std::size_t callbackOffset = 0U;
            if (executableSection == image.sections.end() ||
                !rvaToFileOffset(bytes, image, callbackRva,
                                 1U, callbackOffset)) {
                return failure("PE32 TLS callback does not point into file-backed executable code");
            }
            try {
                result.tls.callbackRvas.push_back(callbackRva);
            } catch (...) {
                return failure("Could not allocate the PE32 TLS callback list");
            }
        }
        if (!terminated) {
            return failure("PE32 TLS callback array has no terminator within the supported limit");
        }
    }

    result.valid = true;
    return result;
}


TlsDirectory64Result loadTlsDirectory64(
    std::span<const std::uint8_t> bytes, const ImageMetadata& image) {
    constexpr std::size_t kDirectorySize=40U, kMaxCallbacks=64U;
    const auto fail=[](const char* m){TlsDirectory64Result r{};r.error=m;return r;};
    if(image.architecture!=Architecture::x64)return fail("PE32+ TLS parsing requires an x64 image");
    if(image.dataDirectories.size()<=kTlsDirectoryIndex){TlsDirectory64Result r{};r.valid=true;return r;}
    const auto d=image.dataDirectories[kTlsDirectoryIndex];
    if((d.address==0U)!=(d.size==0U))return fail("PE32+ TLS directory has an invalid address/size pair");
    if(d.address==0U){TlsDirectory64Result r{};r.valid=true;return r;}
    if(d.size<kDirectorySize||static_cast<std::uint64_t>(d.address)+kDirectorySize>image.sizeOfImage)
        return fail("PE32+ TLS directory is truncated or outside the image");
    std::uint64_t start=0,end=0,index=0,callbacks=0;
    std::uint32_t zero=0,characteristics=0;
    if(!readRvaU64(bytes,image,d.address,start)||!readRvaU64(bytes,image,d.address+8U,end)||
       !readRvaU64(bytes,image,d.address+16U,index)||!readRvaU64(bytes,image,d.address+24U,callbacks)||
       !readRvaU32(bytes,image,d.address+32U,zero)||!readRvaU32(bytes,image,d.address+36U,characteristics))
        return fail("PE32+ TLS directory is not fully file-backed");
    const auto imageEnd=image.imageBase+image.sizeOfImage;
    if(imageEnd<image.imageBase)return fail("PE32+ image address range overflows");
    const auto toRva=[base=image.imageBase,imageEnd](std::uint64_t va,std::uint64_t len,std::uint32_t& out){
        if(va==0U||va<base||va>imageEnd||len>imageEnd-va)return false;
        const auto delta=va-base;if(delta>std::numeric_limits<std::uint32_t>::max())return false;
        out=static_cast<std::uint32_t>(delta);return true;
    };
    TlsDirectory64Result result{};result.present=true;result.tls.zeroFillSize=zero;result.tls.characteristics=characteristics;
    if((start==0U)!=(end==0U)||(start!=0U&&end<start))return fail("PE32+ TLS raw-data VA range is invalid");
    if(start!=0U){
        const auto size=end-start;
        if(size>std::numeric_limits<std::uint32_t>::max()||!toRva(start,size,result.tls.rawDataRva))
            return fail("PE32+ TLS raw-data range is outside the image");
        result.tls.rawDataSize=static_cast<std::uint32_t>(size);
        if(size!=0U){std::size_t off=0U;if(!rvaToFileOffset(bytes,image,result.tls.rawDataRva,result.tls.rawDataSize,off))
            return fail("PE32+ TLS raw-data template is not file-backed");}
    }
    if(!toRva(index,4U,result.tls.addressOfIndexRva)||(result.tls.addressOfIndexRva&3U)!=0U)
        return fail("PE32+ TLS AddressOfIndex is invalid or unaligned");
    std::size_t indexOff=0U;
    if(!rvaToFileOffset(bytes,image,result.tls.addressOfIndexRva,4U,indexOff))
        return fail("PE32+ TLS index storage is not file-backed");
    if(callbacks!=0U){
        if(!toRva(callbacks,8U,result.tls.addressOfCallbacksRva)||(result.tls.addressOfCallbacksRva&7U)!=0U)
            return fail("PE32+ TLS callback-array address is invalid");
        bool terminated=false;
        try{result.tls.callbackRvas.reserve(4U);}catch(...){return fail("Could not allocate the PE32+ TLS callback list");}
        for(std::size_t i=0;i<kMaxCallbacks;++i){
            const auto entry=static_cast<std::uint64_t>(result.tls.addressOfCallbacksRva)+i*8ULL;
            if(entry>std::numeric_limits<std::uint32_t>::max())return fail("PE32+ TLS callback array exceeds RVA space");
            std::uint64_t callbackVa=0U;
            if(!readRvaU64(bytes,image,static_cast<std::uint32_t>(entry),callbackVa))
                return fail("PE32+ TLS callback array is not file-backed");
            if(callbackVa==0U){terminated=true;break;}
            std::uint32_t callbackRva=0U;
            if(!toRva(callbackVa,1U,callbackRva))return fail("PE32+ TLS callback VA is outside the image");
            const auto section=std::find_if(image.sections.begin(),image.sections.end(),[callbackRva](const Section& s){
                const auto span=std::max(s.virtualSize,s.rawDataSize);
                return (s.characteristics&kSectionMemExecute)!=0U&&callbackRva>=s.virtualAddress&&
                    static_cast<std::uint64_t>(callbackRva)<static_cast<std::uint64_t>(s.virtualAddress)+span;});
            std::size_t callbackOff=0U;
            if(section==image.sections.end()||!rvaToFileOffset(bytes,image,callbackRva,1U,callbackOff))
                return fail("PE32+ TLS callback is not file-backed executable code");
            try{result.tls.callbackRvas.push_back(callbackRva);}catch(...){return fail("Could not allocate the PE32+ TLS callback list");}
        }
        if(!terminated)return fail("PE32+ TLS callback array has no terminator within the supported limit");
    }
    result.valid=true;return result;
}

} // namespace wincompat::pe
