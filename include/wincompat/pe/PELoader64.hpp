#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/pe/PEImage.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace wincompat::pe {

struct PE32PlusLoadOptions {
    // When unset, the image is mapped at its preferred PE32+ ImageBase.
    // A different base requires a valid DIR64 relocation directory.
    std::optional<std::uint64_t> requestedImageBase;
};

struct LoadedSection64 {
    std::string name;
    std::uint64_t base{0U};
    std::uint32_t virtualAddress{0U};
    std::uint32_t mappedSize{0U};
    std::uint32_t rawDataSize{0U};
    std::uint32_t characteristics{0U};
};

struct LoadedImage64 {
    bool valid{false};
    std::uint64_t imageBase{0U};
    std::uint64_t entryPoint{0U};
    bool hasEntryPoint{false};
    std::vector<LoadedSection64> sections;
    std::string error;
};

// Maps a PE32+ x64 image into bounded 64-bit guest memory. DIR64 base
// relocations are applied when requestedImageBase differs from ImageBase.
// This does not resolve imports, create a process, or execute guest code.
[[nodiscard]] LoadedImage64 loadPE32Plus(
    std::span<const std::uint8_t> file,
    cpu::Memory64& memory,
    const PE32PlusLoadOptions& options = {});

} // namespace wincompat::pe
