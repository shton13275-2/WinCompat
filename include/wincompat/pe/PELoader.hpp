#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/pe/PEImage.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wincompat::pe {

struct LoadedSection32 {
    std::string name;
    std::uint32_t base{0};
    std::uint32_t virtualAddress{0};
    std::uint32_t mappedSize{0};
    std::uint32_t rawDataSize{0};
    std::uint32_t characteristics{0};
};

struct LoadedImage32 {
    bool valid{false};
    std::uint32_t imageBase{0};
    std::uint32_t entryPoint{0};
    bool hasEntryPoint{false};
    std::vector<LoadedSection32> sections;
    std::string error;
};

// Maps a PE32 x86 image into bounded guest memory. This only places bytes and
// applies memory permissions; it does not relocate the image, resolve imports,
// create a process, or execute guest code.
[[nodiscard]] LoadedImage32 loadPE32(
    std::span<const std::uint8_t> file,
    cpu::Memory32& memory);

} // namespace wincompat::pe
