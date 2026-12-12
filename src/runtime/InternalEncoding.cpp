#include "wincompat/runtime/InternalEncoding.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace wincompat::runtime::encoding {
namespace {

// Appends one code point as UTF-8. The caller has already range-checked it.
void appendUtf8(std::vector<std::uint8_t>& out, std::uint32_t codePoint) {
    if (codePoint <= 0x7FU) {
        out.push_back(static_cast<std::uint8_t>(codePoint));
    } else if (codePoint <= 0x7FFU) {
        out.push_back(static_cast<std::uint8_t>(0xC0U | (codePoint >> 6U)));
        out.push_back(static_cast<std::uint8_t>(0x80U | (codePoint & 0x3FU)));
    } else if (codePoint <= 0xFFFFU) {
        out.push_back(static_cast<std::uint8_t>(0xE0U | (codePoint >> 12U)));
        out.push_back(static_cast<std::uint8_t>(0x80U | ((codePoint >> 6U) & 0x3FU)));
        out.push_back(static_cast<std::uint8_t>(0x80U | (codePoint & 0x3FU)));
    } else {
        out.push_back(static_cast<std::uint8_t>(0xF0U | (codePoint >> 18U)));
        out.push_back(static_cast<std::uint8_t>(0x80U | ((codePoint >> 12U) & 0x3FU)));
        out.push_back(static_cast<std::uint8_t>(0x80U | ((codePoint >> 6U) & 0x3FU)));
        out.push_back(static_cast<std::uint8_t>(0x80U | (codePoint & 0x3FU)));
    }
}

bool decodeUtf8(const std::uint8_t* data,
                std::size_t size,
                std::vector<std::uint16_t>& out) {
    for (std::size_t index = 0U; index < size;) {
        const std::uint8_t lead = data[index];
        std::uint32_t codePoint = 0U;
        std::size_t continuation = 0U;
        if (lead <= 0x7FU) {
            codePoint = lead;
        } else if ((lead & 0xE0U) == 0xC0U) {
            codePoint = lead & 0x1FU;
            continuation = 1U;
        } else if ((lead & 0xF0U) == 0xE0U) {
            codePoint = lead & 0x0FU;
            continuation = 2U;
        } else if ((lead & 0xF8U) == 0xF0U) {
            codePoint = lead & 0x07U;
            continuation = 3U;
        } else {
            return false; // 0x80..0xBF lead or 0xF8..0xFF
        }
        if (index + continuation >= size) return false;
        for (std::size_t offset = 1U; offset <= continuation; ++offset) {
            const std::uint8_t trail = data[index + offset];
            if ((trail & 0xC0U) != 0x80U) return false;
            codePoint = (codePoint << 6U) | (trail & 0x3FU);
        }
        // Overlong forms, surrogates, and values beyond the Unicode range.
        if ((continuation == 1U && codePoint < 0x80U) ||
            (continuation == 2U && codePoint < 0x800U) ||
            (continuation == 3U && codePoint < 0x10000U) ||
            (codePoint >= 0xD800U && codePoint <= 0xDFFFU) ||
            codePoint > 0x10FFFFU) {
            return false;
        }
        if (codePoint <= 0xFFFFU) {
            out.push_back(static_cast<std::uint16_t>(codePoint));
        } else {
            const std::uint32_t biased = codePoint - 0x10000U;
            out.push_back(static_cast<std::uint16_t>(0xD800U + (biased >> 10U)));
            out.push_back(static_cast<std::uint16_t>(0xDC00U + (biased & 0x3FFU)));
        }
        index += continuation + 1U;
    }
    return true;
}

// Folds UTF-16 into code points, rejecting unpaired surrogates.
bool foldCodePoints(const std::uint16_t* data,
                    std::size_t size,
                    std::vector<std::uint32_t>& out) {
    for (std::size_t index = 0U; index < size; ++index) {
        const std::uint32_t unit = data[index];
        if (unit >= 0xD800U && unit <= 0xDBFFU) {
            if (index + 1U >= size) return false;
            const std::uint32_t trail = data[index + 1U];
            if (trail < 0xDC00U || trail > 0xDFFFU) return false;
            out.push_back(0x10000U + ((unit - 0xD800U) << 10U) + (trail - 0xDC00U));
            ++index;
        } else if (unit >= 0xDC00U && unit <= 0xDFFFU) {
            return false;
        } else {
            out.push_back(unit);
        }
    }
    return true;
}

} // namespace

std::optional<CodePage> classifyCodePage(std::uint32_t codePage) noexcept {
    if (codePage == kCodePageAcp || codePage == kCodePage1252) return CodePage::cp1252;
    if (codePage == kCodePageOemcp || codePage == kCodePage437) return CodePage::cp437;
    if (codePage == kCodePageUtf8) return CodePage::utf8;
    return std::nullopt;
}

bool decodeNarrow(const std::uint8_t* data,
                  std::size_t size,
                  CodePage page,
                  std::vector<std::uint16_t>& out) {
    out.clear();
    if (size != 0U && data == nullptr) return false;
    if (page == CodePage::utf8) return decodeUtf8(data, size, out);

    const auto& high = (page == CodePage::cp1252) ? kCp1252High : kCp437High;
    out.reserve(size);
    for (std::size_t index = 0U; index < size; ++index) {
        const std::uint8_t byte = data[index];
        out.push_back(byte <= 0x7FU ? static_cast<std::uint16_t>(byte)
                                    : high[static_cast<std::size_t>(byte) - 0x80U]);
    }
    return true;
}

bool encodeNarrow(const std::uint16_t* data,
                  std::size_t size,
                  CodePage page,
                  std::vector<std::uint8_t>& out,
                  bool& usedDefault) {
    out.clear();
    usedDefault = false;
    if (size != 0U && data == nullptr) return false;

    std::vector<std::uint32_t> codePoints;
    codePoints.reserve(size);
    if (!foldCodePoints(data, size, codePoints)) return false;

    if (page == CodePage::utf8) {
        out.reserve(size * 3U);
        for (const std::uint32_t codePoint : codePoints) appendUtf8(out, codePoint);
        return true;
    }

    const auto& high = (page == CodePage::cp1252) ? kCp1252High : kCp437High;
    out.reserve(codePoints.size());
    for (const std::uint32_t codePoint : codePoints) {
        if (codePoint <= 0x7FU) {
            out.push_back(static_cast<std::uint8_t>(codePoint));
            continue;
        }
        std::uint8_t narrow = kDefaultNarrowChar;
        for (std::size_t slot = 0U; slot < high.size(); ++slot) {
            if (high[slot] == codePoint) {
                narrow = static_cast<std::uint8_t>(0x80U + slot);
                break;
            }
        }
        if (narrow == kDefaultNarrowChar) usedDefault = true;
        out.push_back(narrow);
    }
    return true;
}

} // namespace wincompat::runtime::encoding
