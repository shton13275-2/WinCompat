#pragma once

#include "wincompat/pe/PEParser.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wincompat::pe {

struct DataDirectory {
    std::uint32_t address{0};
    std::uint32_t size{0};
};

struct Section {
    std::string name;
    std::uint32_t virtualSize{0};
    std::uint32_t virtualAddress{0};
    std::uint32_t rawDataSize{0};
    std::uint32_t rawDataOffset{0};
    std::uint32_t characteristics{0};
};

// Describes the executable's layout without mapping memory or executing code.
struct ImageMetadata {
    Architecture architecture{Architecture::unsupported};
    std::uint16_t machine{0};
    std::uint16_t fileCharacteristics{0};
    std::uint64_t imageBase{0};
    std::uint32_t entryPointRva{0};
    std::uint32_t sectionAlignment{0};
    std::uint32_t fileAlignment{0};
    std::uint32_t sizeOfImage{0};
    std::uint32_t sizeOfHeaders{0};
    std::vector<DataDirectory> dataDirectories;
    std::vector<Section> sections;
};

struct ImageMetadataResult {
    bool valid{false};
    ImageMetadata image;
    std::string error;
};

struct ImportedSymbol {
    bool byOrdinal{false};
    std::uint16_t ordinal{0};
    std::uint16_t hint{0};
    std::string name;
};

struct ImportedModule {
    std::string name;
    std::uint32_t lookupTableRva{0};
    std::uint32_t addressTableRva{0};
    std::vector<ImportedSymbol> symbols;
};

struct ImportTableResult {
    bool valid{false};
    std::vector<ImportedModule> modules;
    std::string error;
};

// Reads PE metadata and validates file-backed section ranges.
// This function does not map sections, resolve imports, or execute code.
[[nodiscard]] ImageMetadataResult loadMetadata(std::span<const std::uint8_t> bytes);

// Reads normal import descriptors and PE32/PE32+ lookup thunks. It reports
// imported module/symbol names but does not load DLLs or resolve addresses.
[[nodiscard]] ImportTableResult loadImports(
    std::span<const std::uint8_t> bytes,
    const ImageMetadata& image);

} // namespace wincompat::pe
