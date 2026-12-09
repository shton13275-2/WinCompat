#pragma once

#include <cstdint>
#include <span>
#include <string>

namespace wincompat::pe {

enum class Architecture { x86, x64, unsupported };

struct ParseResult {
    bool valid{false};
    Architecture architecture{Architecture::unsupported};
    std::uint16_t machine{0};
    std::uint16_t optionalHeaderMagic{0};
    std::string error;
};

// Inspects PE headers only. It never maps sections or executes code.
[[nodiscard]] ParseResult inspect(std::span<const std::uint8_t> bytes);

} // namespace wincompat::pe
