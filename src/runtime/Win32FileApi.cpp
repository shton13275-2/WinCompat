#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/GuestProcessEnvironment.hpp"
#include "wincompat/runtime/Win32ProcessApi.hpp"
#include "wincompat/runtime/GuestThreadScheduler.hpp"
#include "wincompat/runtime/Win32SyncObjects.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <map>
#include <memory>
#include <unordered_map>
#include <string>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState32;
using cpu::Memory32;
using cpu::MemoryPermissions;
using cpu::Register32;
using cpu::Stack32;

constexpr std::uint32_t kThunkStride = 16U;
constexpr std::uint32_t kThunkBytes =
    static_cast<std::uint32_t>(kFileWin32ApiCount) * kThunkStride;
constexpr std::uint32_t kAllowedAccess = kGenericRead | kGenericWrite;
constexpr std::uint32_t kMaximumPathLength = 260U;
constexpr std::uint32_t kErrorDirectory = 267U;
constexpr std::uint32_t kErrorEnvironmentVariableNotFound = 203U;
constexpr std::uint32_t kMaximumEnvironmentStringLength = 2048U;
constexpr std::uint32_t kMaximumExpandedEnvironmentStringLength = 32767U;
constexpr std::size_t kMaximumUtf8PathBytes =
    static_cast<std::size_t>(kMaximumPathLength) * 4U;

constexpr std::uint32_t kEnvironmentSnapshotPageSize = 0x1000U;
constexpr std::uint32_t kEnvironmentSnapshotStart = 0x60000000U;
constexpr std::uint32_t kEnvironmentSnapshotEnd = 0x70000000U;

struct EnvironmentStringAllocations {
    std::unordered_map<std::uint32_t, bool> blocks;
    std::uint32_t nextAddress{kEnvironmentSnapshotStart};
};

bool appendUtf8CodePoint(std::uint32_t codePoint, std::string& output) {
    if (codePoint <= 0x7FU) {
        output.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7FFU) {
        output.push_back(static_cast<char>(0xC0U | (codePoint >> 6U)));
        output.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
    } else if (codePoint <= 0xFFFFU) {
        output.push_back(static_cast<char>(0xE0U | (codePoint >> 12U)));
        output.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
    } else if (codePoint <= 0x10FFFFU) {
        output.push_back(static_cast<char>(0xF0U | (codePoint >> 18U)));
        output.push_back(static_cast<char>(0x80U | ((codePoint >> 12U) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3FU)));
        output.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
    } else {
        return false;
    }
    return true;
}

bool buildAnsiEnvironmentBlock(
    const Memory32& memory,
    std::uint32_t sourceAddress,
    std::vector<std::uint8_t>& output) {
    std::vector<std::uint8_t> source(kEnvironmentSnapshotPageSize, 0U);
    if (sourceAddress == 0U || !memory.readBytes(sourceAddress, source)) {
        return false;
    }
    output.clear();
    try {
        std::size_t offset = 0U;
        bool ended = false;
        while (offset + 1U < source.size()) {
            const auto unit = static_cast<std::uint16_t>(
                source[offset] | (static_cast<std::uint16_t>(source[offset + 1U]) << 8U));
            offset += 2U;
            if (unit == 0U) {
                if (offset + 1U >= source.size()) return false;
                const auto nextUnit = static_cast<std::uint16_t>(
                    source[offset] |
                    (static_cast<std::uint16_t>(source[offset + 1U]) << 8U));
                output.push_back(0U);
                if (nextUnit == 0U) {
                    output.push_back(0U);
                    ended = true;
                    break;
                }
                continue;
            }
            std::uint32_t codePoint = unit;
            if (unit >= 0xD800U && unit <= 0xDBFFU) {
                if (offset + 1U >= source.size()) return false;
                const auto low = static_cast<std::uint16_t>(
                    source[offset] | (static_cast<std::uint16_t>(source[offset + 1U]) << 8U));
                if (low < 0xDC00U || low > 0xDFFFU) return false;
                offset += 2U;
                codePoint = 0x10000U +
                    ((static_cast<std::uint32_t>(unit) - 0xD800U) << 10U) +
                    (static_cast<std::uint32_t>(low) - 0xDC00U);
            } else if (unit >= 0xDC00U && unit <= 0xDFFFU) {
                return false;
            }
            std::string encoded;
            if (!appendUtf8CodePoint(codePoint, encoded)) return false;
            output.insert(output.end(), encoded.begin(), encoded.end());
        }
        if (!ended || output.size() > kEnvironmentSnapshotPageSize) return false;
        output.resize(kEnvironmentSnapshotPageSize, 0U);
        return true;
    } catch (...) {
        return false;
    }
}

void setEax(CpuState32& state, std::uint32_t value) noexcept {
    state.registers[static_cast<std::size_t>(Register32::eax)] = value;
}

bool readArgument(const Memory32& memory,
                  const Stack32& stack,
                  std::size_t index,
                  std::uint32_t& value) noexcept {
    const auto address = static_cast<std::uint64_t>(stack.stackPointer()) +
        4ULL + (static_cast<std::uint64_t>(index) * 4ULL);
    return address <= std::numeric_limits<std::uint32_t>::max() &&
        memory.read32(static_cast<std::uint32_t>(address), value);
}

bool readGuestAnsiString(
    const Memory32& memory,
    std::uint32_t address,
    std::string& value,
    std::uint32_t maximumLength = kMaximumPathLength,
    bool allowEmpty = false) {
    if (address == 0U || maximumLength == 0U) {
        return false;
    }
    value.clear();
    value.reserve(maximumLength);
    for (std::uint32_t index = 0U; index < maximumLength; ++index) {
        const auto current = static_cast<std::uint64_t>(address) + index;
        if (current > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        std::uint8_t character = 0U;
        if (!memory.read8(static_cast<std::uint32_t>(current), character)) {
            return false;
        }
        if (character == 0U) {
            return allowEmpty || !value.empty();
        }
        if (character < 0x20U || character > 0x7EU) {
            return false;
        }
        value.push_back(static_cast<char>(character));
    }
    return false;
}


bool readGuestWideString(
    const Memory32& memory,
    std::uint32_t address,
    std::string& value,
    std::uint32_t maximumLength = kMaximumPathLength,
    bool allowEmpty = false) {
    value.clear();
    if (address == 0U || maximumLength == 0U) {
        return false;
    }
    const auto appendUtf8 = [&value](std::uint32_t codePoint) {
        if (codePoint <= 0x7FU) {
            value.push_back(static_cast<char>(codePoint));
        } else if (codePoint <= 0x7FFU) {
            value.push_back(static_cast<char>(0xC0U | (codePoint >> 6U)));
            value.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        } else if (codePoint <= 0xFFFFU) {
            value.push_back(static_cast<char>(0xE0U | (codePoint >> 12U)));
            value.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3FU)));
            value.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        } else {
            value.push_back(static_cast<char>(0xF0U | (codePoint >> 18U)));
            value.push_back(static_cast<char>(0x80U | ((codePoint >> 12U) & 0x3FU)));
            value.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3FU)));
            value.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        }
    };
    try {
        value.reserve(kMaximumUtf8PathBytes);
        for (std::uint32_t index = 0U; index < maximumLength; ++index) {
            const auto current = static_cast<std::uint64_t>(address) +
                static_cast<std::uint64_t>(index) * 2ULL;
            if (current + 1ULL > std::numeric_limits<std::uint32_t>::max()) {
                value.clear();
                return false;
            }
            std::uint8_t low = 0U;
            std::uint8_t high = 0U;
            if (!memory.read8(static_cast<std::uint32_t>(current), low) ||
                !memory.read8(static_cast<std::uint32_t>(current + 1ULL), high)) {
                value.clear();
                return false;
            }
            const auto unit = static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(low) |
                (static_cast<std::uint16_t>(high) << 8U));
            if (unit == 0U) {
                return allowEmpty || !value.empty();
            }

            std::uint32_t codePoint = unit;
            if (unit >= 0xD800U && unit <= 0xDBFFU) {
                if (index + 1U >= kMaximumPathLength) {
                    value.clear();
                    return false;
                }
                const auto nextAddress = current + 2ULL;
                if (nextAddress + 1ULL > std::numeric_limits<std::uint32_t>::max()) {
                    value.clear();
                    return false;
                }
                std::uint8_t nextLow = 0U;
                std::uint8_t nextHigh = 0U;
                if (!memory.read8(static_cast<std::uint32_t>(nextAddress), nextLow) ||
                    !memory.read8(static_cast<std::uint32_t>(nextAddress + 1ULL), nextHigh)) {
                    value.clear();
                    return false;
                }
                const auto nextUnit = static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(nextLow) |
                    (static_cast<std::uint16_t>(nextHigh) << 8U));
                if (nextUnit < 0xDC00U || nextUnit > 0xDFFFU) {
                    value.clear();
                    return false;
                }
                codePoint = 0x10000U +
                    ((static_cast<std::uint32_t>(unit) - 0xD800U) << 10U) +
                    (static_cast<std::uint32_t>(nextUnit) - 0xDC00U);
                ++index;
            } else if (unit >= 0xDC00U && unit <= 0xDFFFU) {
                value.clear();
                return false;
            }
            appendUtf8(codePoint);
        }
    } catch (...) {
        value.clear();
        return false;
    }
    value.clear();
    return false;
}
bool buildFullPath(
    std::string_view input,
    std::string_view currentDirectory,
    std::string& output,
    std::size_t& filePartOffset) {
    output.clear();
    filePartOffset = 0U;
    if (input.empty() || currentDirectory.empty() ||
        input.size() > kMaximumUtf8PathBytes ||
        currentDirectory.size() > kMaximumUtf8PathBytes) {
        return false;
    }

    std::string combined;
    try {
        combined.assign(input.begin(), input.end());
        std::replace(combined.begin(), combined.end(), '/', '\\');

        const bool driveAbsolute = combined.size() >= 3U &&
            std::isalpha(static_cast<unsigned char>(combined[0U])) != 0 &&
            combined[1U] == ':' && combined[2U] == '\\';
        const bool uncAbsolute = combined.size() >= 2U &&
            combined[0U] == '\\' && combined[1U] == '\\';
        const bool rooted = !combined.empty() && combined[0U] == '\\';
        const bool driveRelative = combined.size() >= 2U &&
            std::isalpha(static_cast<unsigned char>(combined[0U])) != 0 &&
            combined[1U] == ':' && !driveAbsolute;

        if (!driveAbsolute && !uncAbsolute && driveRelative) {
            if (currentDirectory.size() >= 2U &&
                currentDirectory[1U] == ':' &&
                std::tolower(static_cast<unsigned char>(currentDirectory[0U])) ==
                    std::tolower(static_cast<unsigned char>(combined[0U]))) {
                combined = std::string(currentDirectory) + "\\" +
                    combined.substr(2U);
            } else {
                combined = combined.substr(0U, 2U) + "\\" +
                    combined.substr(2U);
            }
        } else if (!driveAbsolute && !uncAbsolute && rooted) {
            if (currentDirectory.size() >= 2U &&
                currentDirectory[1U] == ':') {
                combined = std::string(currentDirectory.substr(0U, 2U)) +
                    combined;
            } else {
                return false;
            }
        } else if (!driveAbsolute && !uncAbsolute) {
            combined = std::string(currentDirectory) + "\\" + combined;
        }

        std::string root;
        std::size_t cursor = 0U;
        std::vector<std::string> components;
        if (combined.size() >= 3U &&
            std::isalpha(static_cast<unsigned char>(combined[0U])) != 0 &&
            combined[1U] == ':' && combined[2U] == '\\') {
            root.assign(combined.data(), 3U);
            cursor = 3U;
        } else if (combined.size() >= 2U &&
                   combined[0U] == '\\' &&
                   combined[1U] == '\\') {
            cursor = 2U;
            std::vector<std::string> uncRoot;
            while (cursor < combined.size() && uncRoot.size() < 2U) {
                while (cursor < combined.size() &&
                       combined[cursor] == '\\') {
                    ++cursor;
                }
                const auto start = cursor;
                while (cursor < combined.size() &&
                       combined[cursor] != '\\') {
                    ++cursor;
                }
                if (start == cursor) {
                    return false;
                }
                uncRoot.emplace_back(combined.substr(start, cursor - start));
            }
            if (uncRoot.size() != 2U) {
                return false;
            }
            root = "\\\\" + uncRoot[0U] + "\\" + uncRoot[1U] + "\\";
        } else {
            return false;
        }

        while (cursor < combined.size()) {
            while (cursor < combined.size() &&
                   combined[cursor] == '\\') {
                ++cursor;
            }
            const auto start = cursor;
            while (cursor < combined.size() &&
                   combined[cursor] != '\\') {
                ++cursor;
            }
            if (start == cursor) {
                continue;
            }
            const auto component = combined.substr(start, cursor - start);
            if (component == ".") {
                continue;
            }
            if (component == "..") {
                if (!components.empty()) {
                    components.pop_back();
                }
                continue;
            }
            components.push_back(component);
        }

        output = std::move(root);
        for (const auto& component : components) {
            if (!output.empty() && output.back() != '\\') {
                output.push_back('\\');
            }
            output += component;
        }
        if (output.empty() || output.size() > kMaximumPathLength) {
            output.clear();
            return false;
        }
        const auto separator = output.find_last_of('\\');
        filePartOffset = separator == std::string::npos
            ? 0U : separator + 1U;
        return true;
    } catch (...) {
        output.clear();
        return false;
    }
}

bool readGuestAnsiStringAllowEmpty(
    const Memory32& memory,
    std::uint32_t address,
    std::string& value) {
    if (address == 0U) {
        return false;
    }
    std::uint8_t first = 0U;
    if (!memory.read8(address, first)) {
        return false;
    }
    if (first == 0U) {
        value.clear();
        return true;
    }
    return readGuestAnsiString(memory, address, value);
}

bool readGuestWideStringAllowEmpty(
    const Memory32& memory,
    std::uint32_t address,
    std::string& value) {
    if (address == 0U) {
        return false;
    }
    if (address == std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    std::uint8_t low = 0U;
    std::uint8_t high = 0U;
    if (!memory.read8(address, low) ||
        !memory.read8(address + 1U, high)) {
        return false;
    }
    if (low == 0U && high == 0U) {
        value.clear();
        return true;
    }
    return readGuestWideString(memory, address, value);
}

bool encodeUtf8ToUtf16(std::string_view input,
                         std::vector<std::uint16_t>& output) {
    output.clear();
    try {
        output.reserve(input.size() + 1U);
        for (std::size_t index = 0U; index < input.size();) {
            const auto first = static_cast<std::uint8_t>(input[index]);
            std::uint32_t codePoint = 0U;
            std::size_t count = 0U;
            if (first <= 0x7FU) {
                codePoint = first;
                count = 1U;
            } else if (first >= 0xC2U && first <= 0xDFU) {
                codePoint = first & 0x1FU;
                count = 2U;
            } else if (first >= 0xE0U && first <= 0xEFU) {
                codePoint = first & 0x0FU;
                count = 3U;
            } else if (first >= 0xF0U && first <= 0xF4U) {
                codePoint = first & 0x07U;
                count = 4U;
            } else {
                output.clear();
                return false;
            }
            if (index + count > input.size()) {
                output.clear();
                return false;
            }
            for (std::size_t offset = 1U; offset < count; ++offset) {
                const auto next = static_cast<std::uint8_t>(input[index + offset]);
                if ((next & 0xC0U) != 0x80U) {
                    output.clear();
                    return false;
                }
                codePoint = (codePoint << 6U) | (next & 0x3FU);
            }
            if ((count == 2U && codePoint < 0x80U) ||
                (count == 3U && codePoint < 0x800U) ||
                (count == 4U && codePoint < 0x10000U) ||
                codePoint > 0x10FFFFU ||
                (codePoint >= 0xD800U && codePoint <= 0xDFFFU)) {
                output.clear();
                return false;
            }
            if (codePoint <= 0xFFFFU) {
                output.push_back(static_cast<std::uint16_t>(codePoint));
            } else {
                codePoint -= 0x10000U;
                output.push_back(static_cast<std::uint16_t>(
                    0xD800U | (codePoint >> 10U)));
                output.push_back(static_cast<std::uint16_t>(
                    0xDC00U | (codePoint & 0x3FFU)));
            }
            index += count;
        }
    } catch (...) {
        output.clear();
        return false;
    }
    return true;
}

bool isChildPath(std::string_view candidate,
                 std::string_view parent) noexcept {
    if (parent.empty() || candidate.size() <= parent.size() ||
        candidate.compare(0U, parent.size(), parent) != 0) {
        return false;
    }
    if (parent == "/") {
        return candidate.front() == '/';
    }
    return candidate[parent.size()] == '/';
}


bool wildcardMatch(std::string_view pattern,
                   std::string_view value) noexcept {
    std::size_t patternIndex = 0U;
    std::size_t valueIndex = 0U;
    std::size_t lastStar = std::string_view::npos;
    std::size_t retryValue = 0U;
    while (valueIndex < value.size()) {
        if (patternIndex < pattern.size() &&
            (pattern[patternIndex] == '?' ||
             pattern[patternIndex] == value[valueIndex])) {
            ++patternIndex;
            ++valueIndex;
        } else if (patternIndex < pattern.size() &&
                   pattern[patternIndex] == '*') {
            lastStar = patternIndex++;
            retryValue = valueIndex;
        } else if (lastStar != std::string_view::npos) {
            patternIndex = lastStar + 1U;
            valueIndex = ++retryValue;
        } else {
            return false;
        }
    }
    while (patternIndex < pattern.size() && pattern[patternIndex] == '*') {
        ++patternIndex;
    }
    return patternIndex == pattern.size();
}

bool encodeFindData(Memory32& memory,
                    std::uint32_t address,
                    const VirtualFileEntry& entry,
                    bool wide,
                    std::uint32_t& error) {
    error = 0U;
    const std::size_t structureSize = wide ? 592U : 320U;
    if (address == 0U || !memory.canWrite(address, structureSize)) {
        error = kErrorNoAccess;
        return false;
    }
    std::vector<std::uint8_t> data;
    try {
        data.assign(structureSize, 0U);
    } catch (...) {
        error = 8U;
        return false;
    }
    const auto store32 = [&data](std::size_t offset, std::uint32_t value) {
        for (std::size_t index = 0U; index < 4U; ++index) {
            data[offset + index] = static_cast<std::uint8_t>(
                (value >> (index * 8U)) & 0xFFU);
        }
    };
    store32(0U, entry.attributes);
    store32(28U, static_cast<std::uint32_t>(entry.size >> 32U));
    store32(32U, static_cast<std::uint32_t>(entry.size & 0xFFFFFFFFULL));

    constexpr std::size_t kFileNameOffset = 44U;
    if (!wide) {
        if (entry.name.size() >= 260U) {
            error = kErrorFilenameExcedRange;
            return false;
        }
        for (std::size_t index = 0U; index < entry.name.size(); ++index) {
            const auto byte = static_cast<unsigned char>(entry.name[index]);
            if (byte < 0x20U || byte > 0x7EU) {
                error = kErrorNoUnicodeTranslation;
                return false;
            }
            data[kFileNameOffset + index] = byte;
        }
    } else {
        std::vector<std::uint16_t> units;
        try {
            units.reserve(entry.name.size());
            for (std::size_t index = 0U; index < entry.name.size();) {
                const auto lead = static_cast<unsigned char>(entry.name[index]);
                std::uint32_t codePoint = 0U;
                std::size_t continuationCount = 0U;
                if (lead <= 0x7FU) {
                    codePoint = lead;
                } else if ((lead & 0xE0U) == 0xC0U) {
                    codePoint = lead & 0x1FU;
                    continuationCount = 1U;
                } else if ((lead & 0xF0U) == 0xE0U) {
                    codePoint = lead & 0x0FU;
                    continuationCount = 2U;
                } else if ((lead & 0xF8U) == 0xF0U) {
                    codePoint = lead & 0x07U;
                    continuationCount = 3U;
                } else {
                    error = kWin32ErrorInvalidParameter;
                    return false;
                }
                if (index + continuationCount >= entry.name.size()) {
                    error = kWin32ErrorInvalidParameter;
                    return false;
                }
                for (std::size_t step = 1U; step <= continuationCount; ++step) {
                    const auto byte = static_cast<unsigned char>(
                        entry.name[index + step]);
                    if ((byte & 0xC0U) != 0x80U) {
                        error = kWin32ErrorInvalidParameter;
                        return false;
                    }
                    codePoint = (codePoint << 6U) | (byte & 0x3FU);
                }
                if ((continuationCount == 1U && codePoint < 0x80U) ||
                    (continuationCount == 2U && codePoint < 0x800U) ||
                    (continuationCount == 3U && codePoint < 0x10000U) ||
                    codePoint > 0x10FFFFU ||
                    (codePoint >= 0xD800U && codePoint <= 0xDFFFU)) {
                    error = kWin32ErrorInvalidParameter;
                    return false;
                }
                if (codePoint <= 0xFFFFU) {
                    units.push_back(static_cast<std::uint16_t>(codePoint));
                } else {
                    codePoint -= 0x10000U;
                    units.push_back(static_cast<std::uint16_t>(
                        0xD800U + (codePoint >> 10U)));
                    units.push_back(static_cast<std::uint16_t>(
                        0xDC00U + (codePoint & 0x3FFU)));
                }
                index += continuationCount + 1U;
                if (units.size() >= 260U) {
                    error = kErrorFilenameExcedRange;
                    return false;
                }
            }
        } catch (...) {
            error = 8U;
            return false;
        }
        for (std::size_t index = 0U; index < units.size(); ++index) {
            data[kFileNameOffset + index * 2U] =
                static_cast<std::uint8_t>(units[index] & 0xFFU);
            data[kFileNameOffset + index * 2U + 1U] =
                static_cast<std::uint8_t>((units[index] >> 8U) & 0xFFU);
        }
    }
    if (!memory.writeBytes(address, data)) {
        error = kErrorNoAccess;
        return false;
    }
    return true;
}

struct Definition {
    const char* name;
    std::uint32_t cleanup;
    GuestApiHandler handler;
};

} // namespace

VirtualFileSystem::VirtualFileSystem(std::size_t maximumFileBytes) noexcept
    : maximumFileBytes_(std::min(
          maximumFileBytes,
          static_cast<std::size_t>(
              std::numeric_limits<std::uint32_t>::max()))) {}

bool VirtualFileSystem::normalizePath(
    std::string_view path,
    std::string& normalized) noexcept {
    if (path.empty() || path.size() > kMaximumUtf8PathBytes) {
        return false;
    }

    try {
        std::string converted;
        converted.reserve(path.size());
        for (const char rawCharacter : path) {
            const auto character = static_cast<unsigned char>(rawCharacter);
            if (character < 0x20U || character == 0x7FU) {
                return false;
            }
            char value = rawCharacter;
            if (character == static_cast<unsigned char>('\\')) {
                value = '/';
            } else if (character < 0x80U) {
                value = static_cast<char>(std::tolower(character));
            }
            converted.push_back(value);
        }

        std::size_t cursor = 0U;
        std::string result;
        if (converted.size() >= 2U &&
            std::isalpha(static_cast<unsigned char>(converted[0])) != 0 &&
            converted[1] == ':') {
            result.append(converted.substr(0U, 2U));
            cursor = 2U;
        } else if (converted.find(':') != std::string::npos) {
            return false;
        }

        if (cursor < converted.size() && converted[cursor] == '/') {
            result.push_back('/');
            while (cursor < converted.size() && converted[cursor] == '/') {
                ++cursor;
            }
        }

        bool hasSegment = false;
        while (cursor < converted.size()) {
            while (cursor < converted.size() && converted[cursor] == '/') {
                ++cursor;
            }
            if (cursor >= converted.size()) {
                break;
            }
            const auto segmentStart = cursor;
            while (cursor < converted.size() && converted[cursor] != '/') {
                ++cursor;
            }
            const auto segment = converted.substr(segmentStart, cursor - segmentStart);
            if (segment == "..") {
                return false;
            }
            if (segment == "." || segment.empty()) {
                continue;
            }
            if (hasSegment || (!result.empty() && result.back() != '/' &&
                               result.back() != ':')) {
                result.push_back('/');
            }
            result.append(segment);
            hasSegment = true;
        }

        if (result.empty() || result == "/" ||
            (result.size() == 2U && result[1] == ':')) {
            return false;
        }
        normalized = std::move(result);
        return true;
    } catch (...) {
        return false;
    }
}

bool VirtualFileSystem::directoryExistsNormalized(
    std::string_view path) const noexcept {
    for (const auto& directory : directories_) {
        if (directory == path || isChildPath(directory, path)) {
            return true;
        }
    }
    for (const auto& file : files_) {
        if (isChildPath(file.first, path)) {
            return true;
        }
    }
    return false;
}

bool VirtualFileSystem::directoryHasChildrenNormalized(
    std::string_view path) const noexcept {
    for (const auto& directory : directories_) {
        if (isChildPath(directory, path)) {
            return true;
        }
    }
    for (const auto& file : files_) {
        if (isChildPath(file.first, path)) {
            return true;
        }
    }
    return false;
}

std::uint32_t VirtualFileSystem::allocateHandle() noexcept {
    constexpr std::uint32_t kFirstHandle = 0x10000U;
    for (std::uint32_t attempt = 0U; attempt < 0x100000U; ++attempt) {
        auto candidate = nextHandle_++;
        if (nextHandle_ < kFirstHandle ||
            nextHandle_ == kInvalidFileHandle) {
            nextHandle_ = kFirstHandle;
        }
        if (candidate != 0U && candidate != kInvalidFileHandle &&
            handles_.find(candidate) == handles_.end() &&
            findHandles_.find(candidate) == findHandles_.end()) {
            return candidate;
        }
    }
    return kInvalidFileHandle;
}

bool VirtualFileSystem::createFile(
    std::string_view path,
    std::uint32_t desiredAccess,
    std::uint32_t shareMode,
    std::uint32_t creationDisposition,
    std::uint32_t& handle,
    std::uint32_t& error) noexcept {
    handle = kInvalidFileHandle;
    error = 0U;
    if ((desiredAccess & ~kAllowedAccess) != 0U) {
        error = kErrorAccessDenied;
        return false;
    }
    if ((shareMode & ~kFileShareMask) != 0U) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    if (creationDisposition < kCreateNew ||
        creationDisposition > kTruncateExisting ||
        ((creationDisposition == kCreateAlways ||
          creationDisposition == kTruncateExisting) &&
         (desiredAccess & kGenericWrite) == 0U)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    std::string normalized;
    if (!normalizePath(path, normalized)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    try {
        if (directoryExistsNormalized(normalized)) {
            error = kErrorAccessDenied;
            return false;
        }
        auto file = files_.find(normalized);
        const bool existed = file != files_.end();

        // Sharing rules are symmetric across all live handles for this path.
        for (const auto& opened : handles_) {
            const auto& existing = opened.second;
            if (existing.path != normalized) {
                continue;
            }
            const bool newReadDenied =
                (desiredAccess & kGenericRead) != 0U &&
                (existing.shareMode & kFileShareRead) == 0U;
            const bool newWriteDenied =
                (desiredAccess & kGenericWrite) != 0U &&
                (existing.shareMode & kFileShareWrite) == 0U;
            const bool existingReadDenied =
                (existing.desiredAccess & kGenericRead) != 0U &&
                (shareMode & kFileShareRead) == 0U;
            const bool existingWriteDenied =
                (existing.desiredAccess & kGenericWrite) != 0U &&
                (shareMode & kFileShareWrite) == 0U;
            if (newReadDenied || newWriteDenied ||
                existingReadDenied || existingWriteDenied) {
                error = kErrorSharingViolation;
                return false;
            }
        }

        if (existed && (desiredAccess & kGenericWrite) != 0U) {
            const auto storedAttributes = attributes_.find(normalized);
            if (storedAttributes != attributes_.end() &&
                (storedAttributes->second & kFileAttributeReadOnly) != 0U) {
                error = kErrorAccessDenied;
                return false;
            }
        }

        switch (creationDisposition) {
        case kCreateNew:
            if (existed) {
                error = kErrorFileExists;
                return false;
            }
            file = files_.try_emplace(normalized).first;
            break;
        case kCreateAlways:
            if (existed) {
                file->second.clear();
                error = kErrorAlreadyExists;
            } else {
                file = files_.try_emplace(normalized).first;
            }
            break;
        case kOpenExisting:
            if (!existed) {
                error = kErrorFileNotFound;
                return false;
            }
            break;
        case kOpenAlways:
            if (existed) {
                error = kErrorAlreadyExists;
            } else {
                file = files_.try_emplace(normalized).first;
            }
            break;
        case kTruncateExisting:
            if (!existed) {
                error = kErrorFileNotFound;
                return false;
            }
            file->second.clear();
            break;
        default:
            error = kWin32ErrorInvalidParameter;
            return false;
        }

        const auto now = Win32ApiEnvironment::systemTimeAsFileTime();
        const auto storedTimes = fileTimes_.find(normalized);
        if (storedTimes == fileTimes_.end()) {
            fileTimes_.emplace(normalized, FileTimes{now, now, now});
        } else if (creationDisposition == kCreateAlways ||
                   creationDisposition == kTruncateExisting) {
            storedTimes->second.lastWriteTime = now;
        }

        const auto candidate = allocateHandle();
        if (candidate == kInvalidFileHandle) {
            error = kErrorAccessDenied;
            return false;
        }
        handles_.emplace(
            candidate, OpenFile{normalized, desiredAccess, shareMode, 0U});
        handle = candidate;
        return true;
    } catch (...) {
        handle = kInvalidFileHandle;
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }
}

bool VirtualFileSystem::readFile(
    std::uint32_t handle,
    std::span<std::uint8_t> destination,
    std::uint32_t& bytesRead,
    std::uint32_t& error) noexcept {
    bytesRead = 0U;
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    if ((open->second.desiredAccess & kGenericRead) == 0U) {
        error = kErrorAccessDenied;
        return false;
    }
    const auto file = files_.find(open->second.path);
    if (file == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }

    const auto storedTimes = fileTimes_.find(open->second.path);
    if (storedTimes != fileTimes_.end()) {
        storedTimes->second.lastAccessTime =
            Win32ApiEnvironment::systemTimeAsFileTime();
    }
    const auto position = open->second.position;
    const auto fileSize = static_cast<std::uint64_t>(file->second.size());
    if (position >= fileSize || destination.empty()) {
        return true;
    }

    const auto available = fileSize - position;
    const auto count = static_cast<std::size_t>(
        std::min<std::uint64_t>(available, destination.size()));
    std::copy_n(
        file->second.begin() + static_cast<std::ptrdiff_t>(position),
        count,
        destination.begin());
    open->second.position += count;
    bytesRead = static_cast<std::uint32_t>(count);
    return true;
}

bool VirtualFileSystem::writeFile(
    std::uint32_t handle,
    std::span<const std::uint8_t> source,
    std::uint32_t& bytesWritten,
    std::uint32_t& error) noexcept {
    bytesWritten = 0U;
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    if ((open->second.desiredAccess & kGenericWrite) == 0U) {
        error = kErrorAccessDenied;
        return false;
    }
    const auto file = files_.find(open->second.path);
    if (file == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    const auto storedAttributes = attributes_.find(open->second.path);
    if (storedAttributes != attributes_.end() &&
        (storedAttributes->second & kFileAttributeReadOnly) != 0U) {
        error = kErrorAccessDenied;
        return false;
    }

    const auto end = open->second.position +
        static_cast<std::uint64_t>(source.size());
    if (end < open->second.position ||
        end > maximumFileBytes_ ||
        end > std::numeric_limits<std::uint32_t>::max()) {
        error = kErrorNoAccess;
        return false;
    }

    try {
        if (end > file->second.size()) {
            file->second.resize(static_cast<std::size_t>(end), 0U);
        }
    } catch (...) {
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }

    if (!source.empty()) {
        std::copy(
            source.begin(), source.end(),
            file->second.begin() +
                static_cast<std::ptrdiff_t>(open->second.position));
    }
    open->second.position = end;
    if (!source.empty()) {
        const auto storedTimes = fileTimes_.find(open->second.path);
        if (storedTimes != fileTimes_.end()) {
            storedTimes->second.lastWriteTime =
                Win32ApiEnvironment::systemTimeAsFileTime();
        }
    }
    bytesWritten = static_cast<std::uint32_t>(source.size());
    return true;
}

bool VirtualFileSystem::closeHandle(
    std::uint32_t handle,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto found = handles_.find(handle);
    if (found == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    handles_.erase(found);
    return true;
}

bool VirtualFileSystem::getFileSize(
    std::uint32_t handle,
    std::uint32_t& size,
    std::uint32_t& error) const noexcept {
    size = 0U;
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    const auto file = files_.find(open->second.path);
    if (file == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    size = static_cast<std::uint32_t>(file->second.size());
    return true;
}


bool VirtualFileSystem::setEndOfFile(
    std::uint32_t handle,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    if ((open->second.desiredAccess & kGenericWrite) == 0U) {
        error = kErrorAccessDenied;
        return false;
    }
    const auto file = files_.find(open->second.path);
    if (file == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    const auto storedAttributes = attributes_.find(open->second.path);
    if (storedAttributes != attributes_.end() &&
        (storedAttributes->second & kFileAttributeReadOnly) != 0U) {
        error = kErrorAccessDenied;
        return false;
    }
    if (open->second.position > maximumFileBytes_ ||
        open->second.position > std::numeric_limits<std::uint32_t>::max()) {
        error = kErrorNoAccess;
        return false;
    }
    try {
        file->second.resize(static_cast<std::size_t>(open->second.position), 0U);
        const auto storedTimes = fileTimes_.find(open->second.path);
        if (storedTimes != fileTimes_.end()) {
            storedTimes->second.lastWriteTime =
                Win32ApiEnvironment::systemTimeAsFileTime();
        }
        return true;
    } catch (...) {
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }
}

bool VirtualFileSystem::flushFileBuffers(
    std::uint32_t handle,
    std::uint32_t& error) const noexcept {
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    if ((open->second.desiredAccess & kGenericWrite) == 0U) {
        error = kErrorAccessDenied;
        return false;
    }
    if (files_.find(open->second.path) == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    // The virtual filesystem is memory-backed, so there is no host buffer to flush.
    return true;
}

bool VirtualFileSystem::getFileType(
    std::uint32_t handle,
    std::uint32_t& type,
    std::uint32_t& error) const noexcept {
    type = kFileTypeUnknown;
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    if (files_.find(open->second.path) == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    type = kFileTypeDisk;
    return true;
}

bool VirtualFileSystem::getFileInformation(
    std::uint32_t handle,
    VirtualFileInformation& information,
    std::uint32_t& error) const noexcept {
    information = {};
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    const auto file = files_.find(open->second.path);
    if (file == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    const auto storedAttributes = attributes_.find(open->second.path);
    information.attributes = storedAttributes == attributes_.end()
        ? kFileAttributeArchive
        : storedAttributes->second;
    information.size = static_cast<std::uint64_t>(file->second.size());
    const auto storedTimes = fileTimes_.find(open->second.path);
    if (storedTimes != fileTimes_.end()) {
        information.creationTime = storedTimes->second.creationTime;
        information.lastAccessTime = storedTimes->second.lastAccessTime;
        information.lastWriteTime = storedTimes->second.lastWriteTime;
    }

    // Stable process-local file identity (FNV-1a over the normalized path).
    std::uint64_t hash = 14695981039346656037ULL;
    for (const unsigned char byte : open->second.path) {
        hash ^= byte;
        hash *= 1099511628211ULL;
    }
    information.fileIndex = hash;
    return true;
}

bool VirtualFileSystem::getFileTimes(
    std::uint32_t handle,
    std::uint64_t& creationTime,
    std::uint64_t& lastAccessTime,
    std::uint64_t& lastWriteTime,
    std::uint32_t& error) const noexcept {
    creationTime = 0U;
    lastAccessTime = 0U;
    lastWriteTime = 0U;
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    if (files_.find(open->second.path) == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    const auto storedTimes = fileTimes_.find(open->second.path);
    if (storedTimes == fileTimes_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    creationTime = storedTimes->second.creationTime;
    lastAccessTime = storedTimes->second.lastAccessTime;
    lastWriteTime = storedTimes->second.lastWriteTime;
    return true;
}

bool VirtualFileSystem::setFileTimes(
    std::uint32_t handle,
    bool setCreationTime,
    std::uint64_t creationTime,
    bool setLastAccessTime,
    std::uint64_t lastAccessTime,
    bool setLastWriteTime,
    std::uint64_t lastWriteTime,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    if ((open->second.desiredAccess & kGenericWrite) == 0U) {
        error = kErrorAccessDenied;
        return false;
    }
    if (files_.find(open->second.path) == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    const auto storedTimes = fileTimes_.find(open->second.path);
    if (storedTimes == fileTimes_.end()) {
        error = kErrorFileNotFound;
        return false;
    }
    if (setCreationTime) {
        storedTimes->second.creationTime = creationTime;
    }
    if (setLastAccessTime) {
        storedTimes->second.lastAccessTime = lastAccessTime;
    }
    if (setLastWriteTime) {
        storedTimes->second.lastWriteTime = lastWriteTime;
    }
    return true;
}

bool VirtualFileSystem::setFilePointer(
    std::uint32_t handle,
    std::int64_t distance,
    std::uint32_t moveMethod,
    std::uint64_t& newPosition,
    std::uint32_t& error) noexcept {
    newPosition = 0U;
    error = 0U;
    const auto open = handles_.find(handle);
    if (open == handles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    const auto file = files_.find(open->second.path);
    if (file == files_.end()) {
        error = kErrorFileNotFound;
        return false;
    }

    std::int64_t origin = 0;
    switch (moveMethod) {
    case kFileBegin:
        origin = 0;
        break;
    case kFileCurrent:
        if (open->second.position >
            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            error = kWin32ErrorInvalidParameter;
            return false;
        }
        origin = static_cast<std::int64_t>(open->second.position);
        break;
    case kFileEnd:
        origin = static_cast<std::int64_t>(file->second.size());
        break;
    default:
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    if ((distance > 0 &&
         origin > std::numeric_limits<std::int64_t>::max() - distance) ||
        (distance < 0 &&
         origin < std::numeric_limits<std::int64_t>::min() - distance)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    const auto target = origin + distance;
    if (target < 0 ||
        static_cast<std::uint64_t>(target) >
            std::numeric_limits<std::uint32_t>::max()) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    newPosition = static_cast<std::uint64_t>(target);
    open->second.position = newPosition;
    return true;
}

bool VirtualFileSystem::readWholeFile(
    std::string_view path,
    std::vector<std::uint8_t>& bytes,
    std::string& normalizedPath) const noexcept {
    bytes.clear();
    normalizedPath.clear();
    std::string normalized;
    if (!normalizePath(path, normalized)) {
        return false;
    }
    const auto found = files_.find(normalized);
    if (found == files_.end()) {
        return false;
    }
    try {
        bytes = found->second;
        normalizedPath = std::move(normalized);
        return true;
    } catch (...) {
        bytes.clear();
        normalizedPath.clear();
        return false;
    }
}


bool VirtualFileSystem::getFileAttributes(
    std::string_view path,
    std::uint32_t& attributes,
    std::uint32_t& error) const noexcept {
    attributes = kInvalidFileAttributes;
    error = 0U;
    std::string normalized;
    if (!normalizePath(path, normalized)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    if (files_.find(normalized) == files_.end()) {
        if (directoryExistsNormalized(normalized)) {
            attributes = kFileAttributeDirectory;
            return true;
        }
        error = kErrorFileNotFound;
        return false;
    }
    const auto stored = attributes_.find(normalized);
    attributes = stored == attributes_.end()
        ? kFileAttributeArchive
        : stored->second;
    return true;
}

bool VirtualFileSystem::setFileAttributes(
    std::string_view path,
    std::uint32_t attributes,
    std::uint32_t& error) noexcept {
    error = 0U;
    constexpr std::uint32_t kSupportedAttributes =
        kFileAttributeReadOnly | kFileAttributeHidden |
        kFileAttributeSystem | kFileAttributeArchive |
        kFileAttributeNormal | kFileAttributeTemporary;
    if (attributes == 0U || (attributes & ~kSupportedAttributes) != 0U ||
        ((attributes & kFileAttributeNormal) != 0U &&
         attributes != kFileAttributeNormal)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    std::string normalized;
    if (!normalizePath(path, normalized)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    if (files_.find(normalized) == files_.end()) {
        error = directoryExistsNormalized(normalized)
            ? kErrorAccessDenied
            : kErrorFileNotFound;
        return false;
    }
    try {
        attributes_[normalized] = attributes;
        return true;
    } catch (...) {
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }
}


bool VirtualFileSystem::createDirectory(
    std::string_view path,
    std::uint32_t& error) noexcept {
    error = 0U;
    std::string normalized;
    if (!normalizePath(path, normalized)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    if (files_.find(normalized) != files_.end() ||
        directoryExistsNormalized(normalized)) {
        error = kErrorAlreadyExists;
        return false;
    }

    try {
        const auto separator = normalized.find_last_of('/');
        if (separator != std::string::npos) {
            const auto parent = normalized.substr(0U, separator);
            const bool rootParent = parent.empty() || parent == "/" ||
                (parent.size() == 2U && parent[1] == ':');
            if (!rootParent && !directoryExistsNormalized(parent)) {
                error = kErrorPathNotFound;
                return false;
            }
        }
        directories_.insert(std::move(normalized));
        return true;
    } catch (...) {
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }
}

bool VirtualFileSystem::removeDirectory(
    std::string_view path,
    std::uint32_t& error) noexcept {
    error = 0U;
    std::string normalized;
    if (!normalizePath(path, normalized)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    if (files_.find(normalized) != files_.end()) {
        error = kErrorAccessDenied;
        return false;
    }
    if (!directoryExistsNormalized(normalized)) {
        error = kErrorPathNotFound;
        return false;
    }
    if (directoryHasChildrenNormalized(normalized)) {
        error = kErrorDirectoryNotEmpty;
        return false;
    }
    directories_.erase(normalized);
    return true;
}

bool VirtualFileSystem::deleteFile(
    std::string_view path,
    std::uint32_t& error) noexcept {
    error = 0U;
    std::string normalized;
    if (!normalizePath(path, normalized)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    const auto file = files_.find(normalized);
    if (file == files_.end()) {
        error = directoryExistsNormalized(normalized)
            ? kErrorAccessDenied
            : kErrorFileNotFound;
        return false;
    }
    const auto storedAttributes = attributes_.find(normalized);
    if (storedAttributes != attributes_.end() &&
        (storedAttributes->second & kFileAttributeReadOnly) != 0U) {
        error = kErrorAccessDenied;
        return false;
    }
    for (const auto& open : handles_) {
        if (open.second.path == normalized) {
            // Delete-pending objects that remain accessible through existing
            // handles are not modeled, so permitted delete sharing is still
            // conservatively denied rather than invalidating those handles.
            error = (open.second.shareMode & kFileShareDelete) == 0U
                ? kErrorSharingViolation
                : kErrorAccessDenied;
            return false;
        }
    }
    files_.erase(file);
    attributes_.erase(normalized);
    fileTimes_.erase(normalized);
    return true;
}


bool VirtualFileSystem::copyFile(
    std::string_view sourcePath,
    std::string_view destinationPath,
    bool failIfExists,
    std::uint32_t& error) noexcept {
    error = 0U;
    std::string source;
    std::string destination;
    if (!normalizePath(sourcePath, source) ||
        !normalizePath(destinationPath, destination) ||
        source == destination) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    const auto sourceFile = files_.find(source);
    if (sourceFile == files_.end()) {
        error = directoryExistsNormalized(source)
            ? kErrorAccessDenied
            : kErrorFileNotFound;
        return false;
    }
    if (directoryExistsNormalized(destination)) {
        error = kErrorAccessDenied;
        return false;
    }

    const auto separator = destination.find_last_of('/');
    if (separator != std::string::npos) {
        const auto parent = destination.substr(0U, separator);
        const bool rootParent = parent.empty() || parent == "/" ||
            (parent.size() == 2U && parent[1] == ':');
        if (!rootParent && !directoryExistsNormalized(parent)) {
            error = kErrorPathNotFound;
            return false;
        }
    }

    const auto destinationFile = files_.find(destination);
    if (destinationFile != files_.end()) {
        if (failIfExists) {
            error = kErrorFileExists;
            return false;
        }
        const auto destinationAttributes = attributes_.find(destination);
        if (destinationAttributes != attributes_.end() &&
            (destinationAttributes->second & kFileAttributeReadOnly) != 0U) {
            error = kErrorAccessDenied;
            return false;
        }
    }

    std::vector<std::uint8_t> copiedBytes;
    try {
        copiedBytes = sourceFile->second;
    } catch (...) {
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }

    const auto sourceAttributes = attributes_.find(source);
    const bool hasSourceAttributes = sourceAttributes != attributes_.end();
    const auto copiedAttributes = hasSourceAttributes
        ? sourceAttributes->second
        : kFileAttributeArchive;
    const auto sourceTimes = fileTimes_.find(source);
    const auto copiedTimes = sourceTimes == fileTimes_.end()
        ? FileTimes{
              Win32ApiEnvironment::systemTimeAsFileTime(),
              Win32ApiEnvironment::systemTimeAsFileTime(),
              Win32ApiEnvironment::systemTimeAsFileTime()}
        : sourceTimes->second;

    const auto previousAttributes = attributes_.find(destination);
    const bool hadPreviousAttributes = previousAttributes != attributes_.end();
    const auto oldAttributes = hadPreviousAttributes
        ? previousAttributes->second
        : 0U;

    try {
        if (hasSourceAttributes) {
            attributes_.insert_or_assign(destination, copiedAttributes);
        } else {
            attributes_.erase(destination);
        }
        files_.insert_or_assign(destination, std::move(copiedBytes));
        fileTimes_.insert_or_assign(destination, copiedTimes);
    } catch (...) {
        if (hadPreviousAttributes) {
            const auto restored = attributes_.find(destination);
            if (restored != attributes_.end()) {
                restored->second = oldAttributes;
            } else {
                try {
                    attributes_.emplace(destination, oldAttributes);
                } catch (...) {
                    // Preserve the primary allocation failure.
                }
            }
        } else {
            attributes_.erase(destination);
        }
        error = 8U; // ERROR_NOT_ENOUGH_MEMORY
        return false;
    }
    return true;
}

bool VirtualFileSystem::moveFile(
    std::string_view sourcePath,
    std::string_view destinationPath,
    std::uint32_t& error) noexcept {
    error = 0U;
    std::string source;
    std::string destination;
    if (!normalizePath(sourcePath, source) ||
        !normalizePath(destinationPath, destination)) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }
    const auto sourceFile = files_.find(source);
    if (sourceFile == files_.end()) {
        error = directoryExistsNormalized(source)
            ? kErrorAccessDenied
            : kErrorFileNotFound;
        return false;
    }
    if (source == destination) {
        return true;
    }
    if (files_.find(destination) != files_.end()) {
        error = kErrorFileExists;
        return false;
    }
    if (directoryExistsNormalized(destination)) {
        error = kErrorAccessDenied;
        return false;
    }

    const auto separator = destination.find_last_of('/');
    if (separator != std::string::npos) {
        const auto parent = destination.substr(0U, separator);
        const bool rootParent = parent.empty() || parent == "/" ||
            (parent.size() == 2U && parent[1] == ':');
        if (!rootParent && !directoryExistsNormalized(parent)) {
            error = kErrorPathNotFound;
            return false;
        }
    }

    // Moving a path requires delete sharing from every open handle.
    for (const auto& handle : handles_) {
        if (handle.second.path == source &&
            (handle.second.shareMode & kFileShareDelete) == 0U) {
            error = kErrorSharingViolation;
            return false;
        }
    }

    // Reserve handle path capacity before modifying the namespace. This lets
    // already-open handles continue to refer to the file after the rename.
    try {
        for (auto& handle : handles_) {
            if (handle.second.path == source) {
                handle.second.path.reserve(destination.size());
            }
        }
    } catch (...) {
        error = 8U;
        return false;
    }

    const auto sourceAttributes = attributes_.find(source);
    const bool hasSourceAttributes = sourceAttributes != attributes_.end();
    const auto movedAttributes = hasSourceAttributes
        ? sourceAttributes->second
        : 0U;
    const auto sourceTimes = fileTimes_.find(source);
    const bool hasSourceTimes = sourceTimes != fileTimes_.end();
    const auto movedTimes = hasSourceTimes ? sourceTimes->second : FileTimes{};

    try {
        const auto inserted = files_.emplace(destination, sourceFile->second);
        if (!inserted.second) {
            error = kErrorFileExists;
            return false;
        }
        if (hasSourceAttributes) {
            try {
                attributes_.emplace(destination, movedAttributes);
            } catch (...) {
                files_.erase(destination);
                error = 8U;
                return false;
            }
        }
        if (hasSourceTimes) {
            try {
                fileTimes_.emplace(destination, movedTimes);
            } catch (...) {
                attributes_.erase(destination);
                files_.erase(destination);
                error = 8U;
                return false;
            }
        }
    } catch (...) {
        error = 8U;
        return false;
    }

    for (auto& handle : handles_) {
        if (handle.second.path == source) {
            handle.second.path.assign(destination);
        }
    }
    files_.erase(source);
    attributes_.erase(source);
    fileTimes_.erase(source);
    return true;
}

bool VirtualFileSystem::findFirstFile(
    std::string_view pattern,
    std::uint32_t& searchHandle,
    VirtualFileEntry& firstEntry,
    std::uint32_t& error) noexcept {
    searchHandle = kInvalidFileHandle;
    firstEntry = {};
    error = 0U;
    if (pattern.empty() || pattern.size() > kMaximumUtf8PathBytes) {
        error = kWin32ErrorInvalidParameter;
        return false;
    }

    try {
        const auto separator = pattern.find_last_of("/\\");
        const auto directoryPart = separator == std::string_view::npos
            ? std::string_view{}
            : pattern.substr(0U, separator);
        auto leafPattern = separator == std::string_view::npos
            ? pattern
            : pattern.substr(separator + 1U);
        if (leafPattern.empty() || leafPattern == "." ||
            leafPattern == ".." ||
            leafPattern.find_first_of("/\\:") != std::string_view::npos) {
            error = kWin32ErrorInvalidParameter;
            return false;
        }

        std::string normalizedPattern;
        normalizedPattern.reserve(leafPattern.size());
        for (const char raw : leafPattern) {
            const auto byte = static_cast<unsigned char>(raw);
            if (byte < 0x20U || byte == 0x7FU) {
                error = kWin32ErrorInvalidParameter;
                return false;
            }
            normalizedPattern.push_back(
                byte < 0x80U ? static_cast<char>(std::tolower(byte)) : raw);
        }

        std::string parent;
        std::string prefix;
        bool rootDirectory = directoryPart.empty();
        if (!directoryPart.empty()) {
            if (directoryPart.size() == 2U &&
                std::isalpha(static_cast<unsigned char>(directoryPart[0])) != 0 &&
                directoryPart[1] == ':') {
                parent.push_back(static_cast<char>(
                    std::tolower(static_cast<unsigned char>(directoryPart[0]))));
                parent.push_back(':');
                prefix = parent + "/";
                rootDirectory = true;
            } else if (directoryPart == "/" || directoryPart == "\\") {
                parent = "/";
                prefix = "/";
                rootDirectory = true;
            } else if (!normalizePath(directoryPart, parent)) {
                error = kWin32ErrorInvalidParameter;
                return false;
            } else {
                prefix = parent + "/";
            }
        }
        if (!rootDirectory && !directoryExistsNormalized(parent)) {
            error = kErrorPathNotFound;
            return false;
        }

        std::map<std::string, VirtualFileEntry> children;
        const auto addPath = [&children, &prefix, this](
            const std::string& fullPath, bool isDirectory) {
            std::string_view remainder;
            if (prefix.empty()) {
                remainder = fullPath;
            } else {
                if (fullPath.size() <= prefix.size() ||
                    fullPath.compare(0U, prefix.size(), prefix) != 0) {
                    return;
                }
                remainder = std::string_view(fullPath).substr(prefix.size());
            }
            if (remainder.empty()) {
                return;
            }
            const auto childSeparator = remainder.find('/');
            const bool childIsDirectory = isDirectory ||
                childSeparator != std::string_view::npos;
            const auto name = std::string(remainder.substr(
                0U, childSeparator == std::string_view::npos
                    ? remainder.size() : childSeparator));
            if (name.empty()) {
                return;
            }
            VirtualFileEntry entry{};
            entry.name = name;
            if (childIsDirectory) {
                entry.attributes = kFileAttributeDirectory;
            } else {
                const auto attr = attributes_.find(fullPath);
                entry.attributes = attr == attributes_.end()
                    ? kFileAttributeArchive : attr->second;
                const auto file = files_.find(fullPath);
                entry.size = file == files_.end()
                    ? 0U : static_cast<std::uint64_t>(file->second.size());
            }
            children.insert_or_assign(name, std::move(entry));
        };

        for (const auto& file : files_) {
            addPath(file.first, false);
        }
        for (const auto& directory : directories_) {
            addPath(directory, true);
        }

        FindState state{};
        for (auto& child : children) {
            if (wildcardMatch(normalizedPattern, child.first)) {
                state.entries.push_back(child.second);
            }
        }
        if (state.entries.empty()) {
            error = kErrorFileNotFound;
            return false;
        }

        const auto candidate = allocateHandle();
        if (candidate == kInvalidFileHandle) {
            error = kErrorAccessDenied;
            return false;
        }
        firstEntry = state.entries.front();
        state.nextIndex = 1U;
        findHandles_.emplace(candidate, std::move(state));
        searchHandle = candidate;
        return true;
    } catch (...) {
        searchHandle = kInvalidFileHandle;
        firstEntry = {};
        error = 8U;
        return false;
    }
}

bool VirtualFileSystem::findNextFile(
    std::uint32_t searchHandle,
    VirtualFileEntry& entry,
    std::uint32_t& error) noexcept {
    entry = {};
    error = 0U;
    const auto found = findHandles_.find(searchHandle);
    if (found == findHandles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    if (found->second.nextIndex >= found->second.entries.size()) {
        error = kErrorNoMoreFiles;
        return false;
    }
    try {
        entry = found->second.entries[found->second.nextIndex++];
        return true;
    } catch (...) {
        error = 8U;
        return false;
    }
}

bool VirtualFileSystem::closeFindHandle(
    std::uint32_t searchHandle,
    std::uint32_t& error) noexcept {
    error = 0U;
    const auto found = findHandles_.find(searchHandle);
    if (found == findHandles_.end()) {
        error = kErrorInvalidHandle;
        return false;
    }
    findHandles_.erase(found);
    return true;
}

std::size_t VirtualFileSystem::fileCount() const noexcept {
    return files_.size();
}

std::size_t VirtualFileSystem::openHandleCount() const noexcept {
    return handles_.size();
}

std::size_t VirtualFileSystem::maximumFileBytes() const noexcept {
    return maximumFileBytes_;
}

std::size_t VirtualFileSystem::usedFileBytes() const noexcept {
    std::size_t total = 0U;
    for (const auto& file : files_) {
        if (file.second.size() > maximumFileBytes_ - total) {
            return maximumFileBytes_;
        }
        total += file.second.size();
    }
    return total;
}

Win32ApiInstallResult registerFileWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& environment,
    VirtualFileSystem& fileSystem,
    std::uint32_t thunkBase,
    GuestThreadScheduler32* threadScheduler,
    GuestSyncObjectManager* syncObjects,
    GuestProcessManager32* processManager,
    GuestProcessEnvironment32* processEnvironment) {
    Win32ApiInstallResult result{};
    result.thunkBase = thunkBase;
    if ((thunkBase % kThunkStride) != 0U ||
        static_cast<std::uint64_t>(thunkBase) + kThunkBytes >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::uint32_t>::max()) + 1ULL) {
        result.error = "File API thunk range is invalid or misaligned";
        return result;
    }

    constexpr std::array<const char*, kFileWin32ApiCount> names{
        "CreateFileA", "CreateFileW", "ReadFile", "WriteFile",
        "CloseHandle", "GetFileSize", "SetFilePointer",
        "GetFileAttributesA", "GetFileAttributesW",
        "SetFileAttributesA", "SetFileAttributesW",
        "CreateDirectoryA", "CreateDirectoryW",
        "RemoveDirectoryA", "RemoveDirectoryW",
        "DeleteFileA", "DeleteFileW",
        "FindFirstFileA", "FindFirstFileW",
        "FindNextFileA", "FindNextFileW", "FindClose",
        "SetEndOfFile", "FlushFileBuffers", "GetFileType",
        "GetFileInformationByHandle", "GetFileTime", "SetFileTime",
        "CopyFileA", "CopyFileW", "MoveFileA", "MoveFileW",
        "GetCurrentDirectoryA", "GetCurrentDirectoryW",
        "SetCurrentDirectoryA", "SetCurrentDirectoryW",
        "GetFullPathNameA", "GetFullPathNameW",
        "GetEnvironmentVariableA", "GetEnvironmentVariableW",
        "SetEnvironmentVariableA", "SetEnvironmentVariableW",
        "ExpandEnvironmentStringsA", "ExpandEnvironmentStringsW",
        "GetEnvironmentStringsA", "GetEnvironmentStringsW",
        "FreeEnvironmentStringsA", "FreeEnvironmentStringsW",
        "GetCommandLineA", "GetCommandLineW"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        if (dispatcher.hasHandler(address)) {
            result.error = "A file API thunk address is already registered";
            return result;
        }
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        if (registry.resolve("kernel32.dll", symbol).status ==
                ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status ==
                ApiLookupStatus::found) {
            result.error = "A file API name is already registered";
            return result;
        }
    }

    if (!memory.map(
            thunkBase, kThunkBytes,
            MemoryPermissions{true, true, false})) {
        result.error = "Could not map file API thunk slots";
        return result;
    }
    std::vector<std::uint8_t> thunkBytes(kThunkBytes, 0x90U);
    for (std::size_t index = 0U; index < names.size(); ++index) {
        const auto offset = index * static_cast<std::size_t>(kThunkStride);
        thunkBytes[offset] = 0x0FU;
        thunkBytes[offset + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, thunkBytes) ||
        !memory.protect(
            thunkBase, kThunkBytes,
            MemoryPermissions{true, false, true})) {
        static_cast<void>(memory.unmap(thunkBase, kThunkBytes));
        result.error = "Could not initialize file API thunks";
        return result;
    }

    const auto makeCreateFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t pathAddress = 0U;
            std::uint32_t access = 0U;
            std::uint32_t shareMode = 0U;
            std::uint32_t securityAttributes = 0U;
            std::uint32_t disposition = 0U;
            std::uint32_t attributes = 0U;
            std::uint32_t templateFile = 0U;
            if (!readArgument(guestMemory, stack, 0U, pathAddress) ||
                !readArgument(guestMemory, stack, 1U, access) ||
                !readArgument(guestMemory, stack, 2U, shareMode) ||
                !readArgument(guestMemory, stack, 3U, securityAttributes) ||
                !readArgument(guestMemory, stack, 4U, disposition) ||
                !readArgument(guestMemory, stack, 5U, attributes) ||
                !readArgument(guestMemory, stack, 6U, templateFile)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            static_cast<void>(attributes);
            if (securityAttributes != 0U || templateFile != 0U) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            std::string path;
            const bool pathRead = wide
                ? readGuestWideString(guestMemory, pathAddress, path)
                : readGuestAnsiString(guestMemory, pathAddress, path);
            if (!pathRead) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            std::uint32_t handle = kInvalidFileHandle;
            std::uint32_t error = 0U;
            if (!fileSystem.createFile(
                    path, access, shareMode, disposition, handle, error)) {
                environment.setLastError(error);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            if (error != 0U) {
                environment.setLastError(error);
            }
            setEax(state, handle);
            return true;
        };
    };
    const auto createFileA = makeCreateFile(false);
    const auto createFileW = makeCreateFile(true);


    const auto makeGetFileAttributes = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t pathAddress = 0U;
            if (!readArgument(guestMemory, stack, 0U, pathAddress)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, kInvalidFileAttributes);
                return true;
            }
            std::string path;
            const bool pathRead = wide
                ? readGuestWideString(guestMemory, pathAddress, path)
                : readGuestAnsiString(guestMemory, pathAddress, path);
            if (!pathRead) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, kInvalidFileAttributes);
                return true;
            }
            std::uint32_t attributes = kInvalidFileAttributes;
            std::uint32_t error = 0U;
            if (!fileSystem.getFileAttributes(path, attributes, error)) {
                environment.setLastError(error);
                setEax(state, kInvalidFileAttributes);
                return true;
            }
            setEax(state, attributes);
            return true;
        };
    };
    const auto getFileAttributesA = makeGetFileAttributes(false);
    const auto getFileAttributesW = makeGetFileAttributes(true);

    const auto makeSetFileAttributes = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t pathAddress = 0U;
            std::uint32_t attributes = 0U;
            if (!readArgument(guestMemory, stack, 0U, pathAddress) ||
                !readArgument(guestMemory, stack, 1U, attributes)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            std::string path;
            const bool pathRead = wide
                ? readGuestWideString(guestMemory, pathAddress, path)
                : readGuestAnsiString(guestMemory, pathAddress, path);
            if (!pathRead) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            if (!fileSystem.setFileAttributes(path, attributes, error)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            setEax(state, 1U);
            return true;
        };
    };
    const auto setFileAttributesA = makeSetFileAttributes(false);
    const auto setFileAttributesW = makeSetFileAttributes(true);


    const auto makeCreateDirectory = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t pathAddress = 0U;
            std::uint32_t securityAttributes = 0U;
            if (!readArgument(guestMemory, stack, 0U, pathAddress) ||
                !readArgument(guestMemory, stack, 1U, securityAttributes)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            if (securityAttributes != 0U) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            std::string path;
            const bool pathRead = wide
                ? readGuestWideString(guestMemory, pathAddress, path)
                : readGuestAnsiString(guestMemory, pathAddress, path);
            if (!pathRead) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            if (!fileSystem.createDirectory(path, error)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            setEax(state, 1U);
            return true;
        };
    };
    const auto createDirectoryA = makeCreateDirectory(false);
    const auto createDirectoryW = makeCreateDirectory(true);

    const auto makeDirectoryOrFileRemoval =
        [&fileSystem, &environment](bool wide, bool directory) {
            return [&fileSystem, &environment, wide, directory](
                CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
                std::uint32_t pathAddress = 0U;
                if (!readArgument(guestMemory, stack, 0U, pathAddress)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                std::string path;
                const bool pathRead = wide
                    ? readGuestWideString(guestMemory, pathAddress, path)
                    : readGuestAnsiString(guestMemory, pathAddress, path);
                if (!pathRead) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                std::uint32_t error = 0U;
                const bool succeeded = directory
                    ? fileSystem.removeDirectory(path, error)
                    : fileSystem.deleteFile(path, error);
                if (!succeeded) {
                    environment.setLastError(error);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, 1U);
                return true;
            };
        };
    const auto removeDirectoryA =
        makeDirectoryOrFileRemoval(false, true);
    const auto removeDirectoryW =
        makeDirectoryOrFileRemoval(true, true);
    const auto deleteFileA =
        makeDirectoryOrFileRemoval(false, false);
    const auto deleteFileW =
        makeDirectoryOrFileRemoval(true, false);


    const auto makeFileCopyOrMove =
        [&fileSystem, &environment](bool wide, bool move) {
            return [&fileSystem, &environment, wide, move](
                CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
                std::uint32_t sourceAddress = 0U;
                std::uint32_t destinationAddress = 0U;
                std::uint32_t failIfExists = 0U;
                if (!readArgument(guestMemory, stack, 0U, sourceAddress) ||
                    !readArgument(guestMemory, stack, 1U, destinationAddress) ||
                    (!move && !readArgument(guestMemory, stack, 2U, failIfExists))) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::string source;
                std::string destination;
                const bool sourceRead = wide
                    ? readGuestWideString(guestMemory, sourceAddress, source)
                    : readGuestAnsiString(guestMemory, sourceAddress, source);
                const bool destinationRead = wide
                    ? readGuestWideString(guestMemory, destinationAddress, destination)
                    : readGuestAnsiString(guestMemory, destinationAddress, destination);
                if (!sourceRead || !destinationRead) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::uint32_t error = 0U;
                const bool succeeded = move
                    ? fileSystem.moveFile(source, destination, error)
                    : fileSystem.copyFile(source, destination,
                                          failIfExists != 0U, error);
                if (!succeeded) {
                    environment.setLastError(error);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, 1U);
                return true;
            };
        };
    const auto copyFileA = makeFileCopyOrMove(false, false);
    const auto copyFileW = makeFileCopyOrMove(true, false);
    const auto moveFileA = makeFileCopyOrMove(false, true);
    const auto moveFileW = makeFileCopyOrMove(true, true);

    const auto makeFindFirstFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t patternAddress = 0U;
            std::uint32_t findDataAddress = 0U;
            if (!readArgument(guestMemory, stack, 0U, patternAddress) ||
                !readArgument(guestMemory, stack, 1U, findDataAddress)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            std::string pattern;
            const bool read = wide
                ? readGuestWideString(guestMemory, patternAddress, pattern)
                : readGuestAnsiString(guestMemory, patternAddress, pattern);
            if (!read) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            std::uint32_t searchHandle = kInvalidFileHandle;
            std::uint32_t error = 0U;
            VirtualFileEntry entry{};
            if (!fileSystem.findFirstFile(
                    pattern, searchHandle, entry, error)) {
                environment.setLastError(error);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            if (!encodeFindData(guestMemory, findDataAddress, entry, wide, error)) {
                std::uint32_t ignored = 0U;
                static_cast<void>(fileSystem.closeFindHandle(searchHandle, ignored));
                environment.setLastError(error);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            setEax(state, searchHandle);
            return true;
        };
    };
    const auto findFirstFileA = makeFindFirstFile(false);
    const auto findFirstFileW = makeFindFirstFile(true);

    const auto makeFindNextFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t searchHandle = 0U;
            std::uint32_t findDataAddress = 0U;
            if (!readArgument(guestMemory, stack, 0U, searchHandle) ||
                !readArgument(guestMemory, stack, 1U, findDataAddress)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            VirtualFileEntry entry{};
            if (!fileSystem.findNextFile(searchHandle, entry, error)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            if (!encodeFindData(guestMemory, findDataAddress, entry, wide, error)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            setEax(state, 1U);
            return true;
        };
    };
    const auto findNextFileA = makeFindNextFile(false);
    const auto findNextFileW = makeFindNextFile(true);

    const auto findClose = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t searchHandle = 0U;
        if (!readArgument(guestMemory, stack, 0U, searchHandle)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool closed = fileSystem.closeFindHandle(searchHandle, error);
        if (!closed) {
            environment.setLastError(error);
        }
        setEax(state, closed ? 1U : 0U);
        return true;
    };

    const auto readFile = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::uint32_t bufferAddress = 0U;
        std::uint32_t bytesToRead = 0U;
        std::uint32_t bytesReadAddress = 0U;
        std::uint32_t overlapped = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, bufferAddress) ||
            !readArgument(guestMemory, stack, 2U, bytesToRead) ||
            !readArgument(guestMemory, stack, 3U, bytesReadAddress) ||
            !readArgument(guestMemory, stack, 4U, overlapped)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (overlapped != 0U || bytesReadAddress == 0U ||
            !guestMemory.canWrite(bytesReadAddress, sizeof(std::uint32_t)) ||
            (bytesToRead != 0U &&
             (bufferAddress == 0U ||
              !guestMemory.canWrite(bufferAddress, bytesToRead)))) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }

        std::vector<std::uint8_t> data;
        try {
            data.resize(bytesToRead);
        } catch (...) {
            environment.setLastError(8U);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t bytesRead = 0U;
        std::uint32_t error = 0U;
        if (!fileSystem.readFile(handle, data, bytesRead, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        if (bytesRead != 0U &&
            !guestMemory.writeBytes(
                bufferAddress,
                std::span<const std::uint8_t>(data.data(), bytesRead))) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        if (!guestMemory.write32(bytesReadAddress, bytesRead)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto writeFile = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::uint32_t bufferAddress = 0U;
        std::uint32_t bytesToWrite = 0U;
        std::uint32_t bytesWrittenAddress = 0U;
        std::uint32_t overlapped = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, bufferAddress) ||
            !readArgument(guestMemory, stack, 2U, bytesToWrite) ||
            !readArgument(guestMemory, stack, 3U, bytesWrittenAddress) ||
            !readArgument(guestMemory, stack, 4U, overlapped)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (overlapped != 0U || bytesWrittenAddress == 0U ||
            !guestMemory.canWrite(
                bytesWrittenAddress, sizeof(std::uint32_t)) ||
            (bytesToWrite != 0U &&
             (bufferAddress == 0U ||
              !guestMemory.canRead(bufferAddress, bytesToWrite)))) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }

        std::vector<std::uint8_t> data;
        try {
            data.resize(bytesToWrite);
        } catch (...) {
            environment.setLastError(8U);
            setEax(state, 0U);
            return true;
        }
        if (bytesToWrite != 0U &&
            !guestMemory.readBytes(bufferAddress, data)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t bytesWritten = 0U;
        std::uint32_t error = 0U;
        if (!fileSystem.writeFile(handle, data, bytesWritten, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        if (!guestMemory.write32(bytesWrittenAddress, bytesWritten)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto closeHandle = [
        &fileSystem, &environment, threadScheduler, syncObjects, processManager](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        bool closed = fileSystem.closeHandle(handle, error);
        if (!closed && threadScheduler != nullptr) {
            closed = threadScheduler->closeThread(handle, error);
        }
        if (!closed && syncObjects != nullptr) {
            closed = syncObjects->closeHandle(handle, error);
        }
        if (!closed && processManager != nullptr) {
            closed = processManager->closeHandle(handle, error);
        }
        if (!closed) {
            environment.setLastError(error);
        }
        setEax(state, closed ? 1U : 0U);
        return true;
    };

    const auto getFileSize = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::uint32_t highAddress = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, highAddress)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, kInvalidFileHandle);
            return true;
        }
        if (highAddress != 0U &&
            !guestMemory.canWrite(highAddress, sizeof(std::uint32_t))) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, kInvalidFileHandle);
            return true;
        }
        std::uint32_t size = 0U;
        std::uint32_t error = 0U;
        if (!fileSystem.getFileSize(handle, size, error)) {
            environment.setLastError(error);
            setEax(state, kInvalidFileHandle);
            return true;
        }
        if (highAddress != 0U &&
            !guestMemory.write32(highAddress, 0U)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, kInvalidFileHandle);
            return true;
        }
        setEax(state, size);
        return true;
    };


    const auto setEndOfFile = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        if (!fileSystem.setEndOfFile(handle, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto flushFileBuffers = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        if (!fileSystem.flushFileBuffers(handle, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto getFileType = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, kFileTypeUnknown);
            return true;
        }
        std::uint32_t type = kFileTypeUnknown;
        std::uint32_t error = 0U;
        if (!fileSystem.getFileType(handle, type, error)) {
            environment.setLastError(error);
            setEax(state, kFileTypeUnknown);
            return true;
        }
        setEax(state, type);
        return true;
    };

    const auto getFileInformationByHandle =
        [&fileSystem, &environment](
            CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
            std::uint32_t handle = 0U;
            std::uint32_t informationAddress = 0U;
            if (!readArgument(guestMemory, stack, 0U, handle) ||
                !readArgument(guestMemory, stack, 1U, informationAddress)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(state, 0U);
                return true;
            }
            if (informationAddress == 0U ||
                !guestMemory.canWrite(informationAddress, 52U)) {
                environment.setLastError(kErrorNoAccess);
                setEax(state, 0U);
                return true;
            }
            VirtualFileInformation information{};
            std::uint32_t error = 0U;
            if (!fileSystem.getFileInformation(handle, information, error)) {
                environment.setLastError(error);
                setEax(state, 0U);
                return true;
            }
            std::array<std::uint8_t, 52U> data{};
            const auto store32 = [&data](std::size_t offset, std::uint32_t value) {
                for (std::size_t index = 0U; index < 4U; ++index) {
                    data[offset + index] = static_cast<std::uint8_t>(
                        (value >> (index * 8U)) & 0xFFU);
                }
            };
            const auto store64 = [&store32](std::size_t offset,
                                            std::uint64_t value) {
                store32(offset, static_cast<std::uint32_t>(
                    value & 0xFFFFFFFFULL));
                store32(offset + 4U, static_cast<std::uint32_t>(
                    value >> 32U));
            };
            store32(0U, information.attributes);
            store64(4U, information.creationTime);
            store64(12U, information.lastAccessTime);
            store64(20U, information.lastWriteTime);
            store32(28U, 1U); // Stable virtual volume serial number.
            store32(32U, static_cast<std::uint32_t>(information.size >> 32U));
            store32(36U, static_cast<std::uint32_t>(
                information.size & 0xFFFFFFFFULL));
            store32(40U, 1U); // The virtual filesystem has no hard links.
            store32(44U, static_cast<std::uint32_t>(information.fileIndex >> 32U));
            store32(48U, static_cast<std::uint32_t>(
                information.fileIndex & 0xFFFFFFFFULL));
            if (!guestMemory.writeBytes(informationAddress, data)) {
                environment.setLastError(kErrorNoAccess);
                setEax(state, 0U);
                return true;
            }
            setEax(state, 1U);
            return true;
        };

    const auto getFileTime = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::array<std::uint32_t, 3U> outputs{};
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, outputs[0]) ||
            !readArgument(guestMemory, stack, 2U, outputs[1]) ||
            !readArgument(guestMemory, stack, 3U, outputs[2])) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        for (const auto address : outputs) {
            if (address != 0U && !guestMemory.canWrite(address, 8U)) {
                environment.setLastError(kErrorNoAccess);
                setEax(state, 0U);
                return true;
            }
        }
        std::uint64_t creation = 0U, access = 0U, write = 0U;
        std::uint32_t error = 0U;
        if (!fileSystem.getFileTimes(handle, creation, access, write, error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        const std::array<std::uint64_t, 3U> values{creation, access, write};
        for (std::size_t index = 0U; index < outputs.size(); ++index) {
            if (outputs[index] != 0U &&
                (!guestMemory.write32(
                     outputs[index],
                     static_cast<std::uint32_t>(
                         values[index] & 0xFFFFFFFFULL)) ||
                 !guestMemory.write32(
                     outputs[index] + 4U,
                     static_cast<std::uint32_t>(values[index] >> 32U)))) {
                environment.setLastError(kErrorNoAccess);
                setEax(state, 0U);
                return true;
            }
        }
        setEax(state, 1U);
        return true;
    };

    const auto setFileTime = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::array<std::uint32_t, 3U> inputs{};
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, inputs[0]) ||
            !readArgument(guestMemory, stack, 2U, inputs[1]) ||
            !readArgument(guestMemory, stack, 3U, inputs[2])) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        std::array<std::uint64_t, 3U> values{};
        for (std::size_t index = 0U; index < inputs.size(); ++index) {
            if (inputs[index] == 0U) {
                continue;
            }
            std::uint32_t low = 0U, high = 0U;
            if (!guestMemory.canRead(inputs[index], 8U) ||
                !guestMemory.read32(inputs[index], low) ||
                !guestMemory.read32(inputs[index] + 4U, high)) {
                environment.setLastError(kErrorNoAccess);
                setEax(state, 0U);
                return true;
            }
            values[index] = static_cast<std::uint64_t>(low) |
                (static_cast<std::uint64_t>(high) << 32U);
        }
        std::uint32_t error = 0U;
        if (!fileSystem.setFileTimes(
                handle, inputs[0] != 0U, values[0],
                inputs[1] != 0U, values[1],
                inputs[2] != 0U, values[2], error)) {
            environment.setLastError(error);
            setEax(state, 0U);
            return true;
        }
        setEax(state, 1U);
        return true;
    };

    const auto setFilePointer = [&fileSystem, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t handle = 0U;
        std::uint32_t distanceLow = 0U;
        std::uint32_t distanceHighAddress = 0U;
        std::uint32_t moveMethod = 0U;
        if (!readArgument(guestMemory, stack, 0U, handle) ||
            !readArgument(guestMemory, stack, 1U, distanceLow) ||
            !readArgument(guestMemory, stack, 2U, distanceHighAddress) ||
            !readArgument(guestMemory, stack, 3U, moveMethod)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, kInvalidFileHandle);
            return true;
        }

        std::int32_t highDistance = 0;
        if (distanceHighAddress != 0U) {
            std::uint32_t rawHigh = 0U;
            if (!guestMemory.read32(distanceHighAddress, rawHigh)) {
                environment.setLastError(kErrorNoAccess);
                setEax(state, kInvalidFileHandle);
                return true;
            }
            highDistance = static_cast<std::int32_t>(rawHigh);
        }
        const auto lowDistance = static_cast<std::int32_t>(distanceLow);
        constexpr std::int64_t kHighWordScale = 4294967296LL;
        const auto distance =
            static_cast<std::int64_t>(highDistance) * kHighWordScale +
            static_cast<std::int64_t>(lowDistance);

        std::uint64_t newPosition = 0U;
        std::uint32_t error = 0U;
        if (!fileSystem.setFilePointer(
                handle, distance, moveMethod, newPosition, error)) {
            environment.setLastError(error);
            setEax(state, kInvalidFileHandle);
            return true;
        }
        if (distanceHighAddress != 0U &&
            !guestMemory.write32(
                distanceHighAddress,
                static_cast<std::uint32_t>(newPosition >> 32U))) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, kInvalidFileHandle);
            return true;
        }
        setEax(state, static_cast<std::uint32_t>(
            newPosition & 0xFFFFFFFFULL));
        return true;
    };

    const auto getCurrentDirectoryA = [processEnvironment, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t capacity = 0U;
        std::uint32_t output = 0U;
        if (!readArgument(guestMemory, stack, 0U, capacity) ||
            !readArgument(guestMemory, stack, 1U, output)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (processEnvironment == nullptr ||
            !processEnvironment->initialized()) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        const auto& path = processEnvironment->currentDirectory();
        if (path.empty() || path.size() >= kMaximumPathLength) {
            environment.setLastError(kErrorFilenameExcedRange);
            setEax(state, 0U);
            return true;
        }
        const auto required = static_cast<std::uint32_t>(path.size());
        if (capacity == 0U || capacity <= required) {
            setEax(state, required + 1U);
            return true;
        }
        std::vector<std::uint8_t> bytes;
        bytes.reserve(path.size() + 1U);
        for (const char character : path) {
            bytes.push_back(static_cast<std::uint8_t>(
                static_cast<unsigned char>(character)));
        }
        bytes.push_back(0U);
        if (output == 0U || !guestMemory.canWrite(
                output, static_cast<std::uint32_t>(bytes.size()))) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        if (!guestMemory.writeBytes(output, bytes)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        setEax(state, required);
        return true;
    };



    auto environmentStringAllocations =
        std::make_shared<EnvironmentStringAllocations>();
    const auto makeGetEnvironmentStrings =
        [processEnvironment, environmentStringAllocations, &environment](bool wide) {
            return [processEnvironment, environmentStringAllocations, &environment, wide](
                CpuState32& state, Memory32& guestMemory, const Stack32&) {
                if (processEnvironment == nullptr || !processEnvironment->initialized()) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                const auto source = processEnvironment->environmentAddress();
                std::vector<std::uint8_t> snapshot;
                try {
                    if (wide) {
                        snapshot.assign(kEnvironmentSnapshotPageSize, 0U);
                        if (source == 0U || !guestMemory.readBytes(source, snapshot)) {
                            environment.setLastError(kErrorNoAccess);
                            setEax(state, 0U);
                            return true;
                        }
                    } else if (!buildAnsiEnvironmentBlock(guestMemory, source, snapshot)) {
                        environment.setLastError(kErrorNoAccess);
                        setEax(state, 0U);
                        return true;
                    }
                } catch (...) {
                    environment.setLastError(8U);
                    setEax(state, 0U);
                    return true;
                }

                auto candidate = environmentStringAllocations->nextAddress;
                bool mapped = false;
                while (candidate < kEnvironmentSnapshotEnd) {
                    if (guestMemory.map(
                            candidate, kEnvironmentSnapshotPageSize,
                            MemoryPermissions{true, true, false})) {
                        mapped = true;
                        break;
                    }
                    candidate += kEnvironmentSnapshotPageSize;
                }
                if (!mapped || !guestMemory.writeBytes(candidate, snapshot)) {
                    if (mapped) static_cast<void>(
                        guestMemory.unmap(candidate, kEnvironmentSnapshotPageSize));
                    environment.setLastError(8U);
                    setEax(state, 0U);
                    return true;
                }
                try {
                    environmentStringAllocations->blocks.emplace(candidate, wide);
                    environmentStringAllocations->nextAddress =
                        candidate + kEnvironmentSnapshotPageSize;
                } catch (...) {
                    static_cast<void>(
                        guestMemory.unmap(candidate, kEnvironmentSnapshotPageSize));
                    environment.setLastError(8U);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, candidate);
                return true;
            };
        };
    const auto getEnvironmentStringsA = makeGetEnvironmentStrings(false);
    const auto getEnvironmentStringsW = makeGetEnvironmentStrings(true);

    const auto makeFreeEnvironmentStrings =
        [environmentStringAllocations, &environment](bool wide) {
            return [environmentStringAllocations, &environment, wide](
                CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
                std::uint32_t address = 0U;
                if (!readArgument(guestMemory, stack, 0U, address)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                const auto found = environmentStringAllocations->blocks.find(address);
                if (found == environmentStringAllocations->blocks.end() ||
                    found->second != wide ||
                    !guestMemory.unmap(address, kEnvironmentSnapshotPageSize)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                environmentStringAllocations->blocks.erase(found);
                setEax(state, 1U);
                return true;
            };
        };
    const auto freeEnvironmentStringsA = makeFreeEnvironmentStrings(false);
    const auto freeEnvironmentStringsW = makeFreeEnvironmentStrings(true);

    const auto getCommandLineA = [processEnvironment, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32&) {
        if (processEnvironment == nullptr ||
            !processEnvironment->initialized()) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        const auto buffer = processEnvironment->commandLineAnsiAddress();
        if (buffer == 0U || !guestMemory.canRead(buffer, 1U)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        setEax(state, buffer);
        return true;
    };

    const auto getCommandLineW = [processEnvironment, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32&) {
        if (processEnvironment == nullptr ||
            !processEnvironment->initialized()) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        const auto parameters = processEnvironment->processParametersAddress();
        const auto descriptor = static_cast<std::uint64_t>(parameters) +
            kGuestProcessParameters32CommandLineOffset;
        std::uint32_t buffer = 0U;
        if (parameters == 0U ||
            descriptor + kGuestUnicodeString32BufferOffset + 3ULL >
                std::numeric_limits<std::uint32_t>::max() ||
            !guestMemory.read32(static_cast<std::uint32_t>(
                descriptor + kGuestUnicodeString32BufferOffset), buffer) ||
            buffer == 0U) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        setEax(state, buffer);
        return true;
    };

    const auto getCurrentDirectoryW = [processEnvironment, &environment](
        CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
        std::uint32_t capacity = 0U;
        std::uint32_t output = 0U;
        if (!readArgument(guestMemory, stack, 0U, capacity) ||
            !readArgument(guestMemory, stack, 1U, output)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        if (processEnvironment == nullptr ||
            !processEnvironment->initialized()) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(state, 0U);
            return true;
        }
        const auto& path = processEnvironment->currentDirectory();
        if (path.empty() || path.size() >= kMaximumUtf8PathBytes) {
            environment.setLastError(kErrorFilenameExcedRange);
            setEax(state, 0U);
            return true;
        }
        std::vector<std::uint16_t> widePath;
        if (!encodeUtf8ToUtf16(path, widePath) ||
            widePath.size() >= kMaximumPathLength) {
            environment.setLastError(kErrorFilenameExcedRange);
            setEax(state, 0U);
            return true;
        }
        const auto required = static_cast<std::uint32_t>(widePath.size());
        if (capacity == 0U || capacity <= required) {
            setEax(state, required + 1U);
            return true;
        }
        const auto outputBytes = (required + 1U) * 2U;
        if (output == 0U ||
            static_cast<std::uint64_t>(output) + outputBytes - 1ULL >
                std::numeric_limits<std::uint32_t>::max() ||
            !guestMemory.canWrite(output, outputBytes)) {
            environment.setLastError(kErrorNoAccess);
            setEax(state, 0U);
            return true;
        }
        for (std::uint32_t index = 0U; index <= required; ++index) {
            const auto unit = index < required ? widePath[index] : 0U;
            const auto address = output + index * 2U;
            if (!guestMemory.write8(address, static_cast<std::uint8_t>(unit & 0xFFU)) ||
                !guestMemory.write8(address + 1U,
                                    static_cast<std::uint8_t>((unit >> 8U) & 0xFFU))) {
                environment.setLastError(kErrorNoAccess);
                setEax(state, 0U);
                return true;
            }
        }
        setEax(state, required);
        return true;
    };

    const auto makeGetFullPathName =
        [processEnvironment, &environment](bool wide) {
            return [processEnvironment, &environment, wide](
                CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
                std::uint32_t inputAddress = 0U;
                std::uint32_t bufferLength = 0U;
                std::uint32_t outputAddress = 0U;
                std::uint32_t filePartPointerAddress = 0U;
                if (!readArgument(guestMemory, stack, 0U, inputAddress) ||
                    !readArgument(guestMemory, stack, 1U, bufferLength) ||
                    !readArgument(guestMemory, stack, 2U, outputAddress) ||
                    !readArgument(guestMemory, stack, 3U, filePartPointerAddress)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                std::string input;
                const bool inputRead = wide
                    ? readGuestWideString(guestMemory, inputAddress, input)
                    : readGuestAnsiString(guestMemory, inputAddress, input);
                if (!inputRead || processEnvironment == nullptr ||
                    !processEnvironment->initialized()) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::string fullPath;
                std::size_t filePartOffset = 0U;
                if (!buildFullPath(
                        input, processEnvironment->currentDirectory(),
                        fullPath, filePartOffset)) {
                    environment.setLastError(kErrorFilenameExcedRange);
                    setEax(state, 0U);
                    return true;
                }

                std::vector<std::uint8_t> outputBytes;
                std::uint32_t required = 0U;
                std::size_t wideFilePartOffset = filePartOffset;
                try {
                    if (wide) {
                        std::vector<std::uint16_t> utf16;
                        std::vector<std::uint16_t> filePartPrefix;
                        if (!encodeUtf8ToUtf16(fullPath, utf16) ||
                            !encodeUtf8ToUtf16(
                                std::string_view(fullPath).substr(
                                    0U, filePartOffset),
                                filePartPrefix) ||
                            utf16.size() >= std::numeric_limits<std::uint32_t>::max()) {
                            environment.setLastError(kErrorNoUnicodeTranslation);
                            setEax(state, 0U);
                            return true;
                        }
                        wideFilePartOffset = filePartPrefix.size();
                        required = static_cast<std::uint32_t>(utf16.size() + 1U);
                        outputBytes.reserve(static_cast<std::size_t>(required) * 2U);
                        for (const auto unit : utf16) {
                            outputBytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
                            outputBytes.push_back(static_cast<std::uint8_t>(unit >> 8U));
                        }
                        outputBytes.push_back(0U);
                        outputBytes.push_back(0U);
                    } else {
                        if (fullPath.size() >= std::numeric_limits<std::uint32_t>::max()) {
                            environment.setLastError(kErrorFilenameExcedRange);
                            setEax(state, 0U);
                            return true;
                        }
                        required = static_cast<std::uint32_t>(fullPath.size() + 1U);
                        outputBytes.assign(fullPath.begin(), fullPath.end());
                        outputBytes.push_back(0U);
                    }
                } catch (...) {
                    environment.setLastError(8U);
                    setEax(state, 0U);
                    return true;
                }

                if (bufferLength < required) {
                    setEax(state, required);
                    return true;
                }
                const auto outputSize = static_cast<std::uint64_t>(outputBytes.size());
                const auto filePartAddress =
                    static_cast<std::uint64_t>(outputAddress) +
                    (wide ? wideFilePartOffset * 2ULL : filePartOffset);
                if (outputAddress == 0U ||
                    !guestMemory.canWrite(outputAddress, outputSize) ||
                    (filePartPointerAddress != 0U &&
                     !guestMemory.canWrite(filePartPointerAddress, 4U)) ||
                    filePartAddress > std::numeric_limits<std::uint32_t>::max()) {
                    environment.setLastError(kErrorNoAccess);
                    setEax(state, 0U);
                    return true;
                }
                if (!guestMemory.writeBytes(outputAddress, outputBytes) ||
                    (filePartPointerAddress != 0U &&
                     !guestMemory.write32(
                         filePartPointerAddress,
                         static_cast<std::uint32_t>(filePartAddress)))) {
                    environment.setLastError(kErrorNoAccess);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, required - 1U);
                return true;
            };
        };
    const auto getFullPathNameA = makeGetFullPathName(false);
    const auto getFullPathNameW = makeGetFullPathName(true);

    const auto makeGetEnvironmentVariable =
        [processEnvironment, &environment](bool wide) {
            return [processEnvironment, &environment, wide](
                CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
                std::uint32_t nameAddress = 0U;
                std::uint32_t outputAddress = 0U;
                std::uint32_t capacity = 0U;
                if (!readArgument(guestMemory, stack, 0U, nameAddress) ||
                    !readArgument(guestMemory, stack, 1U, outputAddress) ||
                    !readArgument(guestMemory, stack, 2U, capacity)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                if (processEnvironment == nullptr ||
                    !processEnvironment->initialized()) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::string name;
                const bool nameRead = wide
                    ? readGuestWideString(
                          guestMemory, nameAddress, name,
                          kMaximumEnvironmentStringLength)
                    : readGuestAnsiString(
                          guestMemory, nameAddress, name,
                          kMaximumEnvironmentStringLength);
                if (!nameRead) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::string value;
                if (!processEnvironment->getEnvironmentVariable(name, value)) {
                    environment.setLastError(kErrorEnvironmentVariableNotFound);
                    setEax(state, 0U);
                    return true;
                }
                if (value.empty()) {
                    if (capacity != 0U) {
                        const auto terminatorSize = wide ? 2U : 1U;
                        if (outputAddress == 0U ||
                            !guestMemory.canWrite(outputAddress, terminatorSize) ||
                            !guestMemory.write8(outputAddress, 0U) ||
                            (wide &&
                             !guestMemory.write8(outputAddress + 1U, 0U))) {
                            environment.setLastError(kErrorNoAccess);
                            setEax(state, 0U);
                            return true;
                        }
                    }
                    environment.setLastError(0U);
                    setEax(state, 0U);
                    return true;
                }

                std::vector<std::uint8_t> outputBytes;
                std::uint32_t required = 0U;
                try {
                    if (wide) {
                        std::vector<std::uint16_t> utf16;
                        if (!encodeUtf8ToUtf16(value, utf16) ||
                            utf16.size() >= std::numeric_limits<std::uint32_t>::max()) {
                            environment.setLastError(kErrorNoUnicodeTranslation);
                            setEax(state, 0U);
                            return true;
                        }
                        required = static_cast<std::uint32_t>(utf16.size() + 1U);
                        outputBytes.reserve(static_cast<std::size_t>(required) * 2U);
                        for (const auto unit : utf16) {
                            outputBytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
                            outputBytes.push_back(static_cast<std::uint8_t>(unit >> 8U));
                        }
                        outputBytes.push_back(0U);
                        outputBytes.push_back(0U);
                    } else {
                        if (value.size() >= std::numeric_limits<std::uint32_t>::max()) {
                            environment.setLastError(kErrorFilenameExcedRange);
                            setEax(state, 0U);
                            return true;
                        }
                        required = static_cast<std::uint32_t>(value.size() + 1U);
                        outputBytes.assign(value.begin(), value.end());
                        outputBytes.push_back(0U);
                    }
                } catch (...) {
                    environment.setLastError(8U);
                    setEax(state, 0U);
                    return true;
                }

                if (capacity < required) {
                    setEax(state, required);
                    return true;
                }
                if (outputAddress == 0U ||
                    !guestMemory.canWrite(outputAddress, outputBytes.size()) ||
                    !guestMemory.writeBytes(outputAddress, outputBytes)) {
                    environment.setLastError(kErrorNoAccess);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, required - 1U);
                return true;
            };
        };
    const auto getEnvironmentVariableA =
        makeGetEnvironmentVariable(false);
    const auto getEnvironmentVariableW =
        makeGetEnvironmentVariable(true);

    const auto makeSetEnvironmentVariable =
        [processEnvironment, &environment](bool wide) {
            return [processEnvironment, &environment, wide](
                CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
                std::uint32_t nameAddress = 0U;
                std::uint32_t valueAddress = 0U;
                if (!readArgument(guestMemory, stack, 0U, nameAddress) ||
                    !readArgument(guestMemory, stack, 1U, valueAddress)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                if (processEnvironment == nullptr ||
                    !processEnvironment->initialized()) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::string name;
                const bool nameRead = wide
                    ? readGuestWideString(guestMemory, nameAddress, name)
                    : readGuestAnsiString(guestMemory, nameAddress, name);
                if (!nameRead) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::optional<std::string> value;
                if (valueAddress != 0U) {
                    std::string decodedValue;
                    const bool valueRead = wide
                        ? readGuestWideStringAllowEmpty(
                            guestMemory, valueAddress, decodedValue)
                        : readGuestAnsiStringAllowEmpty(
                            guestMemory, valueAddress, decodedValue);
                    if (!valueRead) {
                        environment.setLastError(kWin32ErrorInvalidParameter);
                        setEax(state, 0U);
                        return true;
                    }
                    value = std::move(decodedValue);
                }

                std::uint32_t error = 0U;
                if (!processEnvironment->setEnvironmentVariable(
                        name,
                        value.has_value()
                            ? std::optional<std::string_view>(*value)
                            : std::nullopt,
                        error)) {
                    environment.setLastError(error);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, 1U);
                return true;
            };
        };
    const auto setEnvironmentVariableA =
        makeSetEnvironmentVariable(false);
    const auto setEnvironmentVariableW =
        makeSetEnvironmentVariable(true);

    const auto makeExpandEnvironmentStrings =
        [processEnvironment, &environment](bool wide) {
            return [processEnvironment, &environment, wide](
                CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
                std::uint32_t sourceAddress = 0U;
                std::uint32_t outputAddress = 0U;
                std::uint32_t capacity = 0U;
                if (!readArgument(guestMemory, stack, 0U, sourceAddress) ||
                    !readArgument(guestMemory, stack, 1U, outputAddress) ||
                    !readArgument(guestMemory, stack, 2U, capacity)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                if (processEnvironment == nullptr ||
                    !processEnvironment->initialized()) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::string source;
                const bool sourceRead = wide
                    ? readGuestWideString(
                        guestMemory, sourceAddress, source,
                        kMaximumEnvironmentStringLength, true)
                    : readGuestAnsiString(
                        guestMemory, sourceAddress, source,
                        kMaximumEnvironmentStringLength, true);
                if (!sourceRead) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                std::string expanded;
                try {
                    expanded.reserve(source.size());
                    std::size_t cursor = 0U;
                    while (cursor < source.size()) {
                        if (source[cursor] != '%') {
                            expanded.push_back(source[cursor]);
                            ++cursor;
                        } else {
                            const auto closing = source.find('%', cursor + 1U);
                            if (closing == std::string::npos ||
                                closing == cursor + 1U) {
                                expanded.push_back(source[cursor]);
                                ++cursor;
                            } else {
                                const auto name = std::string_view(source).substr(
                                    cursor + 1U, closing - cursor - 1U);
                                std::string value;
                                if (processEnvironment->getEnvironmentVariable(
                                        name, value)) {
                                    expanded.append(value);
                                } else {
                                    expanded.append(
                                        source, cursor, closing - cursor + 1U);
                                }
                                cursor = closing + 1U;
                            }
                        }
                        if (expanded.size() >
                            kMaximumExpandedEnvironmentStringLength) {
                            environment.setLastError(kErrorFilenameExcedRange);
                            setEax(state, 0U);
                            return true;
                        }
                    }
                } catch (...) {
                    environment.setLastError(8U);
                    setEax(state, 0U);
                    return true;
                }

                std::vector<std::uint8_t> outputBytes;
                std::uint32_t required = 0U;
                try {
                    if (wide) {
                        std::vector<std::uint16_t> utf16;
                        if (!encodeUtf8ToUtf16(expanded, utf16)) {
                            environment.setLastError(kErrorNoUnicodeTranslation);
                            setEax(state, 0U);
                            return true;
                        }
                        required = static_cast<std::uint32_t>(utf16.size() + 1U);
                        outputBytes.reserve(static_cast<std::size_t>(required) * 2U);
                        for (const auto unit : utf16) {
                            outputBytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
                            outputBytes.push_back(static_cast<std::uint8_t>(unit >> 8U));
                        }
                        outputBytes.push_back(0U);
                        outputBytes.push_back(0U);
                    } else {
                        required = static_cast<std::uint32_t>(
                            expanded.size() + 1U);
                        outputBytes.assign(expanded.begin(), expanded.end());
                        outputBytes.push_back(0U);
                    }
                } catch (...) {
                    environment.setLastError(8U);
                    setEax(state, 0U);
                    return true;
                }

                if (capacity < required) {
                    setEax(state, required);
                    return true;
                }
                if (outputAddress == 0U ||
                    !guestMemory.canWrite(
                        outputAddress,
                        static_cast<std::uint32_t>(outputBytes.size())) ||
                    !guestMemory.writeBytes(outputAddress, outputBytes)) {
                    environment.setLastError(kErrorNoAccess);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, required);
                return true;
            };
        };
    const auto expandEnvironmentStringsA =
        makeExpandEnvironmentStrings(false);
    const auto expandEnvironmentStringsW =
        makeExpandEnvironmentStrings(true);

    const auto makeSetCurrentDirectory =
        [&fileSystem, processEnvironment, &environment](bool wide) {
            return [&fileSystem, processEnvironment, &environment, wide](
                CpuState32& state, Memory32& guestMemory, const Stack32& stack) {
                std::uint32_t pathAddress = 0U;
                if (!readArgument(guestMemory, stack, 0U, pathAddress)) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                std::string path;
                const bool pathRead = wide
                    ? readGuestWideString(guestMemory, pathAddress, path)
                    : readGuestAnsiString(guestMemory, pathAddress, path);
                if (!pathRead) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }
                if (processEnvironment == nullptr ||
                    !processEnvironment->initialized()) {
                    environment.setLastError(kWin32ErrorInvalidParameter);
                    setEax(state, 0U);
                    return true;
                }

                const auto& currentDirectory =
                    processEnvironment->currentDirectory();
                const bool hasDrive = path.size() >= 2U && path[1U] == ':';
                const bool rooted = !path.empty() &&
                    (path.front() == '\\' || path.front() == '/');
                const bool unc = path.size() >= 2U &&
                    (path[0U] == '\\' || path[0U] == '/') &&
                    (path[1U] == '\\' || path[1U] == '/');
                if (hasDrive && path.size() > 2U &&
                    path[2U] != '\\' && path[2U] != '/') {
                    if (currentDirectory.size() >= 2U &&
                        currentDirectory[1U] == ':' &&
                        std::tolower(static_cast<unsigned char>(
                            currentDirectory[0U])) ==
                        std::tolower(static_cast<unsigned char>(path[0U]))) {
                        path = currentDirectory + "\\" + path.substr(2U);
                    } else {
                        path = path.substr(0U, 2U) + "\\" + path.substr(2U);
                    }
                } else if (!hasDrive && rooted && !unc) {
                    if (currentDirectory.size() >= 2U &&
                        currentDirectory[1U] == ':') {
                        path = currentDirectory.substr(0U, 2U) + path;
                    }
                } else if (!hasDrive && !rooted) {
                    if (currentDirectory.empty()) {
                        environment.setLastError(kErrorPathNotFound);
                        setEax(state, 0U);
                        return true;
                    }
                    path = currentDirectory + "\\" + path;
                }

                std::uint32_t attributes = kInvalidFileAttributes;
                std::uint32_t error = 0U;
                if (!fileSystem.getFileAttributes(path, attributes, error)) {
                    environment.setLastError(
                        error == kErrorFileNotFound ? kErrorPathNotFound : error);
                    setEax(state, 0U);
                    return true;
                }
                if ((attributes & kFileAttributeDirectory) == 0U) {
                    environment.setLastError(kErrorDirectory);
                    setEax(state, 0U);
                    return true;
                }
                if (!processEnvironment->setCurrentDirectory(path, error)) {
                    environment.setLastError(error);
                    setEax(state, 0U);
                    return true;
                }
                setEax(state, 1U);
                return true;
            };
        };
    const auto setCurrentDirectoryA = makeSetCurrentDirectory(false);
    const auto setCurrentDirectoryW = makeSetCurrentDirectory(true);

    const std::array<Definition, kFileWin32ApiCount> definitions{{
        {"CreateFileA", 28U, createFileA},
        {"CreateFileW", 28U, createFileW},
        {"ReadFile", 20U, readFile},
        {"WriteFile", 20U, writeFile},
        {"CloseHandle", 4U, closeHandle},
        {"GetFileSize", 8U, getFileSize},
        {"SetFilePointer", 16U, setFilePointer},
        {"GetFileAttributesA", 4U, getFileAttributesA},
        {"GetFileAttributesW", 4U, getFileAttributesW},
        {"SetFileAttributesA", 8U, setFileAttributesA},
        {"SetFileAttributesW", 8U, setFileAttributesW},
        {"CreateDirectoryA", 8U, createDirectoryA},
        {"CreateDirectoryW", 8U, createDirectoryW},
        {"RemoveDirectoryA", 4U, removeDirectoryA},
        {"RemoveDirectoryW", 4U, removeDirectoryW},
        {"DeleteFileA", 4U, deleteFileA},
        {"DeleteFileW", 4U, deleteFileW},
        {"FindFirstFileA", 8U, findFirstFileA},
        {"FindFirstFileW", 8U, findFirstFileW},
        {"FindNextFileA", 8U, findNextFileA},
        {"FindNextFileW", 8U, findNextFileW},
        {"FindClose", 4U, findClose},
        {"SetEndOfFile", 4U, setEndOfFile},
        {"FlushFileBuffers", 4U, flushFileBuffers},
        {"GetFileType", 4U, getFileType},
        {"GetFileInformationByHandle", 8U, getFileInformationByHandle},
        {"GetFileTime", 16U, getFileTime},
        {"SetFileTime", 16U, setFileTime},
        {"CopyFileA", 12U, copyFileA},
        {"CopyFileW", 12U, copyFileW},
        {"MoveFileA", 8U, moveFileA},
        {"MoveFileW", 8U, moveFileW},
        {"GetCurrentDirectoryA", 8U, getCurrentDirectoryA},
        {"GetCurrentDirectoryW", 8U, getCurrentDirectoryW},
        {"SetCurrentDirectoryA", 4U, setCurrentDirectoryA},
        {"SetCurrentDirectoryW", 4U, setCurrentDirectoryW},
        {"GetFullPathNameA", 16U, getFullPathNameA},
        {"GetFullPathNameW", 16U, getFullPathNameW},
        {"GetEnvironmentVariableA", 12U, getEnvironmentVariableA},
        {"GetEnvironmentVariableW", 12U, getEnvironmentVariableW},
        {"SetEnvironmentVariableA", 8U, setEnvironmentVariableA},
        {"SetEnvironmentVariableW", 8U, setEnvironmentVariableW},
        {"ExpandEnvironmentStringsA", 12U, expandEnvironmentStringsA},
        {"ExpandEnvironmentStringsW", 12U, expandEnvironmentStringsW},
        {"GetEnvironmentStringsA", 0U, getEnvironmentStringsA},
        {"GetEnvironmentStringsW", 0U, getEnvironmentStringsW},
        {"FreeEnvironmentStringsA", 4U, freeEnvironmentStringsA},
        {"FreeEnvironmentStringsW", 4U, freeEnvironmentStringsW},
        {"GetCommandLineA", 0U, getCommandLineA},
        {"GetCommandLineW", 0U, getCommandLineW}
    }};

    for (std::size_t index = 0U; index < definitions.size(); ++index) {
        const auto address =
            thunkBase + static_cast<std::uint32_t>(index) * kThunkStride;
        const auto& definition = definitions[index];
        if (!dispatcher.registerHandler(
                address, definition.cleanup, definition.handler) ||
            !registry.registerFunction(
                "kernel32.dll", definition.name, address) ||
            !registry.registerFunction(
                "kernelbase.dll", definition.name, address)) {
            result.error = "Could not register a file API handler";
            return result;
        }
    }

    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
