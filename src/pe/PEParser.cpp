#include "wincompat/pe/PEParser.hpp"

#include <cstddef>

namespace wincompat::pe {
namespace {
[[nodiscard]] bool hasRange(std::span<const std::uint8_t> bytes, std::size_t offset, std::size_t length) {
    return offset <= bytes.size() && length <= bytes.size() - offset;
}
[[nodiscard]] std::uint16_t readU16(std::span<const std::uint8_t> bytes, std::size_t offset) {
    return static_cast<std::uint16_t>(bytes[offset]) | static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[offset + 1]) << 8U);
}
[[nodiscard]] std::uint32_t readU32(std::span<const std::uint8_t> bytes, std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) | (static_cast<std::uint32_t>(bytes[offset + 1]) << 8U) | (static_cast<std::uint32_t>(bytes[offset + 2]) << 16U) | (static_cast<std::uint32_t>(bytes[offset + 3]) << 24U);
}
}
ParseResult inspect(std::span<const std::uint8_t> bytes) {
    ParseResult result{};
    if (!hasRange(bytes, 0, 0x40) || bytes[0] != 'M' || bytes[1] != 'Z') { result.error = "Missing or truncated DOS header"; return result; }
    const auto peOffset = static_cast<std::size_t>(readU32(bytes, 0x3C));
    if (!hasRange(bytes, peOffset, 24)) { result.error = "Truncated PE header"; return result; }
    if (bytes[peOffset] != 'P' || bytes[peOffset + 1] != 'E' || bytes[peOffset + 2] != 0 || bytes[peOffset + 3] != 0) { result.error = "Invalid PE signature"; return result; }
    result.machine = readU16(bytes, peOffset + 4);
    const auto optionalHeaderSize = readU16(bytes, peOffset + 20);
    const auto optionalHeaderOffset = peOffset + 24;
    if (optionalHeaderSize < 2 || !hasRange(bytes, optionalHeaderOffset, optionalHeaderSize)) { result.error = "Truncated optional header"; return result; }
    result.optionalHeaderMagic = readU16(bytes, optionalHeaderOffset);
    if (result.machine == 0x014C && result.optionalHeaderMagic == 0x010B) result.architecture = Architecture::x86;
    else if (result.machine == 0x8664 && result.optionalHeaderMagic == 0x020B) result.architecture = Architecture::x64;
    else { result.error = "Unsupported or inconsistent PE machine/header type"; return result; }
    result.valid = true;
    return result;
}
} // namespace wincompat::pe
