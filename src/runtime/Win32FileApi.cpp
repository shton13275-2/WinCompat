#include "wincompat/runtime/Win32FileApi.hpp"
#include "wincompat/runtime/GuestThreadScheduler.hpp"
#include "wincompat/runtime/Win32SyncObjects.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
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
constexpr std::size_t kMaximumUtf8PathBytes =
    static_cast<std::size_t>(kMaximumPathLength) * 4U;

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

bool readGuestAnsiString(const Memory32& memory,
                         std::uint32_t address,
                         std::string& value) {
    if (address == 0U) {
        return false;
    }
    value.clear();
    value.reserve(kMaximumPathLength);
    for (std::uint32_t index = 0U; index < kMaximumPathLength; ++index) {
        const auto current = static_cast<std::uint64_t>(address) + index;
        if (current > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        std::uint8_t character = 0U;
        if (!memory.read8(static_cast<std::uint32_t>(current), character)) {
            return false;
        }
        if (character == 0U) {
            return !value.empty();
        }
        if (character < 0x20U || character > 0x7EU) {
            return false;
        }
        value.push_back(static_cast<char>(character));
    }
    return false;
}


bool readGuestWideString(const Memory32& memory,
                         std::uint32_t address,
                         std::string& value) {
    value.clear();
    if (address == 0U) {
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
        for (std::uint32_t index = 0U; index < kMaximumPathLength; ++index) {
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
                return !value.empty();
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
            handles_.find(candidate) == handles_.end()) {
            return candidate;
        }
    }
    return kInvalidFileHandle;
}

bool VirtualFileSystem::createFile(
    std::string_view path,
    std::uint32_t desiredAccess,
    std::uint32_t creationDisposition,
    std::uint32_t& handle,
    std::uint32_t& error) noexcept {
    handle = kInvalidFileHandle;
    error = 0U;
    if ((desiredAccess & ~kAllowedAccess) != 0U) {
        error = kErrorAccessDenied;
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

        const auto candidate = allocateHandle();
        if (candidate == kInvalidFileHandle) {
            error = kErrorAccessDenied;
            return false;
        }
        handles_.emplace(
            candidate, OpenFile{normalized, desiredAccess, 0U});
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
            error = kErrorAccessDenied;
            return false;
        }
    }
    files_.erase(file);
    attributes_.erase(normalized);
    return true;
}

std::size_t VirtualFileSystem::fileCount() const noexcept {
    return files_.size();
}

std::size_t VirtualFileSystem::openHandleCount() const noexcept {
    return handles_.size();
}

Win32ApiInstallResult registerFileWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    Memory32& memory,
    Win32ApiEnvironment& environment,
    VirtualFileSystem& fileSystem,
    std::uint32_t thunkBase,
    GuestThreadScheduler32* threadScheduler,
    GuestSyncObjectManager* syncObjects) {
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
        "DeleteFileA", "DeleteFileW"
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
            static_cast<void>(shareMode);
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
            if (!fileSystem.createFile(path, access, disposition, handle, error)) {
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

    const auto closeHandle = [&fileSystem, &environment, threadScheduler, syncObjects](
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
        {"DeleteFileW", 4U, deleteFileW}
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
