#pragma once

// Pure code page conversions shared by the Win32 string and console modules.
// Nothing here touches guest memory, so the file compiles and tests standalone
// (see tests/standalone/EncodingStandaloneTests.cpp).

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace wincompat::runtime::encoding {

// Code page identifiers as the guest sees them.
inline constexpr std::uint32_t kCodePageAcp = 0U;
inline constexpr std::uint32_t kCodePageOemcp = 1U;
inline constexpr std::uint32_t kCodePage1252 = 1252U;
inline constexpr std::uint32_t kCodePage437 = 437U;
inline constexpr std::uint32_t kCodePageUtf8 = 65001U;

// The character substituted for a code point the code page cannot express.
inline constexpr std::uint8_t kDefaultNarrowChar = 0x3FU; // '?'

// Code points for guest bytes 0x80..0xFF under cp1252.
inline constexpr std::array<std::uint16_t, 128U> kCp1252High{
    0x20ACU, 0x0081U, 0x201AU, 0x0192U, 0x201EU, 0x2026U, 0x2020U, 0x2021U,
    0x02C6U, 0x2030U, 0x0160U, 0x2039U, 0x0152U, 0x008DU, 0x017DU, 0x008FU,
    0x0090U, 0x2018U, 0x2019U, 0x201CU, 0x201DU, 0x2022U, 0x2013U, 0x2014U,
    0x02DCU, 0x2122U, 0x0161U, 0x203AU, 0x0153U, 0x009DU, 0x017EU, 0x0178U,
    0x00A0U, 0x00A1U, 0x00A2U, 0x00A3U, 0x00A4U, 0x00A5U, 0x00A6U, 0x00A7U,
    0x00A8U, 0x00A9U, 0x00AAU, 0x00ABU, 0x00ACU, 0x00ADU, 0x00AEU, 0x00AFU,
    0x00B0U, 0x00B1U, 0x00B2U, 0x00B3U, 0x00B4U, 0x00B5U, 0x00B6U, 0x00B7U,
    0x00B8U, 0x00B9U, 0x00BAU, 0x00BBU, 0x00BCU, 0x00BDU, 0x00BEU, 0x00BFU,
    0x00C0U, 0x00C1U, 0x00C2U, 0x00C3U, 0x00C4U, 0x00C5U, 0x00C6U, 0x00C7U,
    0x00C8U, 0x00C9U, 0x00CAU, 0x00CBU, 0x00CCU, 0x00CDU, 0x00CEU, 0x00CFU,
    0x00D0U, 0x00D1U, 0x00D2U, 0x00D3U, 0x00D4U, 0x00D5U, 0x00D6U, 0x00D7U,
    0x00D8U, 0x00D9U, 0x00DAU, 0x00DBU, 0x00DCU, 0x00DDU, 0x00DEU, 0x00DFU,
    0x00E0U, 0x00E1U, 0x00E2U, 0x00E3U, 0x00E4U, 0x00E5U, 0x00E6U, 0x00E7U,
    0x00E8U, 0x00E9U, 0x00EAU, 0x00EBU, 0x00ECU, 0x00EDU, 0x00EEU, 0x00EFU,
    0x00F0U, 0x00F1U, 0x00F2U, 0x00F3U, 0x00F4U, 0x00F5U, 0x00F6U, 0x00F7U,
    0x00F8U, 0x00F9U, 0x00FAU, 0x00FBU, 0x00FCU, 0x00FDU, 0x00FEU, 0x00FFU,
};
// Code points for guest bytes 0x80..0xFF under cp437.
inline constexpr std::array<std::uint16_t, 128U> kCp437High{
    0x00C7U, 0x00FCU, 0x00E9U, 0x00E2U, 0x00E4U, 0x00E0U, 0x00E5U, 0x00E7U,
    0x00EAU, 0x00EBU, 0x00E8U, 0x00EFU, 0x00EEU, 0x00ECU, 0x00C4U, 0x00C5U,
    0x00C9U, 0x00E6U, 0x00C6U, 0x00F4U, 0x00F6U, 0x00F2U, 0x00FBU, 0x00F9U,
    0x00FFU, 0x00D6U, 0x00DCU, 0x00A2U, 0x00A3U, 0x00A5U, 0x20A7U, 0x0192U,
    0x00E1U, 0x00EDU, 0x00F3U, 0x00FAU, 0x00F1U, 0x00D1U, 0x00AAU, 0x00BAU,
    0x00BFU, 0x2310U, 0x00ACU, 0x00BDU, 0x00BCU, 0x00A1U, 0x00ABU, 0x00BBU,
    0x2591U, 0x2592U, 0x2593U, 0x2502U, 0x2524U, 0x2561U, 0x2562U, 0x2556U,
    0x2555U, 0x2563U, 0x2551U, 0x2557U, 0x255DU, 0x255CU, 0x255BU, 0x2510U,
    0x2514U, 0x2534U, 0x252CU, 0x251CU, 0x2500U, 0x253CU, 0x255EU, 0x255FU,
    0x255AU, 0x2554U, 0x2569U, 0x2566U, 0x2560U, 0x2550U, 0x256CU, 0x2567U,
    0x2568U, 0x2564U, 0x2565U, 0x2559U, 0x2558U, 0x2552U, 0x2553U, 0x256BU,
    0x256AU, 0x2518U, 0x250CU, 0x2588U, 0x2584U, 0x258CU, 0x2590U, 0x2580U,
    0x03B1U, 0x00DFU, 0x0393U, 0x03C0U, 0x03A3U, 0x03C3U, 0x00B5U, 0x03C4U,
    0x03A6U, 0x0398U, 0x03A9U, 0x03B4U, 0x221EU, 0x03C6U, 0x03B5U, 0x2229U,
    0x2261U, 0x00B1U, 0x2265U, 0x2264U, 0x2320U, 0x2321U, 0x00F7U, 0x2248U,
    0x00B0U, 0x2219U, 0x00B7U, 0x221AU, 0x207FU, 0x00B2U, 0x25A0U, 0x00A0U,
};

enum class CodePage { cp1252, cp437, utf8 };

// Returns the modelled code page, or nullopt when unsupported. 0 and 1252 both
// resolve to cp1252; 1 and 437 to cp437, matching GetACP/GetOEMCP.
[[nodiscard]] std::optional<CodePage> classifyCodePage(std::uint32_t codePage) noexcept;

// Decodes narrow text into UTF-16 code units. Returns false for malformed
// UTF-8 (bad lead or trail byte, overlong form, surrogate, > U+10FFFF).
[[nodiscard]] bool decodeNarrow(const std::uint8_t* data,
                                std::size_t size,
                                CodePage page,
                                std::vector<std::uint16_t>& out);

// Encodes UTF-16 code units into narrow text. A code point the page cannot
// express becomes kDefaultNarrowChar and sets usedDefault. Returns false for
// unpaired surrogates in the input.
[[nodiscard]] bool encodeNarrow(const std::uint16_t* data,
                                std::size_t size,
                                CodePage page,
                                std::vector<std::uint8_t>& out,
                                bool& usedDefault);

// Convenience overloads for vector callers.
[[nodiscard]] inline bool decodeNarrow(const std::vector<std::uint8_t>& in,
                                       CodePage page,
                                       std::vector<std::uint16_t>& out) {
    return decodeNarrow(in.data(), in.size(), page, out);
}

[[nodiscard]] inline bool encodeNarrow(const std::vector<std::uint16_t>& in,
                                       CodePage page,
                                       std::vector<std::uint8_t>& out,
                                       bool& usedDefault) {
    return encodeNarrow(in.data(), in.size(), page, out, usedDefault);
}

} // namespace wincompat::runtime::encoding
