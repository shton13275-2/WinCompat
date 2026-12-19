#include "wincompat/runtime/Win32FileApi64.hpp"

#include "wincompat/runtime/Win32FileApi.hpp"

#include <array>
#include <bit>
#include <cstdint>
#include <limits>
#include <new>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

using cpu::CpuState64;
using cpu::Memory64;
using cpu::Register64;

constexpr std::uint64_t kThunkStride = 16U;
constexpr std::uint64_t kThunkBytes =
    static_cast<std::uint64_t>(kFileWin32Api64Count) * kThunkStride;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;
constexpr std::uint64_t kInvalidFileHandle64 = 0xFFFFFFFFFFFFFFFFULL;
constexpr std::uint32_t kFileFlagOverlapped = 0x40000000U;
constexpr std::uint32_t kMaximumTransferBytes = 16U * 1024U * 1024U;
constexpr std::size_t kMaximumPathCharacters = 32768U;
constexpr std::uint32_t kErrorNotEnoughMemory = 8U;
constexpr std::uint32_t kErrorInvalidParameter = 87U;
constexpr std::uint32_t kErrorNotSupported = 50U;

std::uint64_t argument(const CpuState64& state, std::size_t index) noexcept {
    constexpr std::array<Register64, 4U> registers{
        Register64::rcx, Register64::rdx, Register64::r8, Register64::r9
    };
    return index < registers.size()
        ? state.registers[cpu::registerIndex(registers[index])] : 0U;
}

void setReturnValue(CpuState64& state, std::uint64_t value) noexcept {
    state.registers[cpu::registerIndex(Register64::rax)] = value;
}

bool readStackArgument(const CpuState64& state, Memory64& memory,
                       std::uint64_t offset, std::uint64_t& value) noexcept {
    const auto rsp = state.registers[cpu::registerIndex(Register64::rsp)];
    if (rsp > std::numeric_limits<std::uint64_t>::max() - offset) return false;
    return memory.read64(rsp + offset, value);
}

bool read32(Memory64& memory, std::uint64_t address,
            std::uint32_t& value) noexcept {
    std::array<std::uint8_t, 4U> bytes{};
    if (!memory.readBytes(address, bytes)) return false;
    value = static_cast<std::uint32_t>(bytes[0U]) |
        (static_cast<std::uint32_t>(bytes[1U]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2U]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3U]) << 24U);
    return true;
}

bool write32(Memory64& memory, std::uint64_t address,
             std::uint32_t value) noexcept {
    const std::array<std::uint8_t, 4U> bytes{
        static_cast<std::uint8_t>(value),
        static_cast<std::uint8_t>(value >> 8U),
        static_cast<std::uint8_t>(value >> 16U),
        static_cast<std::uint8_t>(value >> 24U)
    };
    return memory.writeBytes(address, bytes);
}

bool appendUtf8(std::uint32_t codePoint, std::string& output) {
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

bool readGuestPath(Memory64& memory, std::uint64_t address, bool wide,
                   std::string& path) noexcept {
    path.clear();
    if (address == 0U) return false;
    try {
        path.reserve(260U);
        for (std::size_t index = 0U; index < kMaximumPathCharacters; ++index) {
            if (!wide) {
                if (address > std::numeric_limits<std::uint64_t>::max() - index) {
                    return false;
                }
                std::uint8_t byte = 0U;
                if (!memory.readBytes(address + index,
                        std::span<std::uint8_t>(&byte, 1U))) return false;
                if (byte == 0U) return true;
                path.push_back(static_cast<char>(byte));
                continue;
            }

            if (index > (std::numeric_limits<std::uint64_t>::max() - address) / 2U) {
                return false;
            }
            const auto unitAddress = address + static_cast<std::uint64_t>(index) * 2U;
            std::array<std::uint8_t, 2U> bytes{};
            if (!memory.readBytes(unitAddress, bytes)) return false;
            const auto first = static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(bytes[0U]) |
                (static_cast<std::uint16_t>(bytes[1U]) << 8U));
            if (first == 0U) return true;

            std::uint32_t codePoint = first;
            if (first >= 0xD800U && first <= 0xDBFFU) {
                if (index + 1U >= kMaximumPathCharacters ||
                    unitAddress > std::numeric_limits<std::uint64_t>::max() - 2U) {
                    return false;
                }
                std::array<std::uint8_t, 2U> nextBytes{};
                if (!memory.readBytes(unitAddress + 2U, nextBytes)) return false;
                const auto second = static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(nextBytes[0U]) |
                    (static_cast<std::uint16_t>(nextBytes[1U]) << 8U));
                if (second < 0xDC00U || second > 0xDFFFU) return false;
                codePoint = 0x10000U +
                    ((static_cast<std::uint32_t>(first) - 0xD800U) << 10U) +
                    (static_cast<std::uint32_t>(second) - 0xDC00U);
                ++index;
            } else if (first >= 0xDC00U && first <= 0xDFFFU) {
                return false;
            }
            if (!appendUtf8(codePoint, path)) return false;
        }
    } catch (...) {
        path.clear();
        return false;
    }
    path.clear();
    return false;
}

bool utf8ToUtf16(std::string_view input, std::u16string& output) {
    output.clear();
    try {
        for (std::size_t index = 0U; index < input.size();) {
            const auto first = static_cast<std::uint8_t>(input[index]);
            std::uint32_t codePoint = 0U;
            std::size_t count = 0U;
            if (first < 0x80U) { codePoint = first; count = 1U; }
            else if ((first & 0xE0U) == 0xC0U) { codePoint = first & 0x1FU; count = 2U; }
            else if ((first & 0xF0U) == 0xE0U) { codePoint = first & 0x0FU; count = 3U; }
            else if ((first & 0xF8U) == 0xF0U) { codePoint = first & 0x07U; count = 4U; }
            else return false;
            if (index + count > input.size()) return false;
            for (std::size_t part = 1U; part < count; ++part) {
                const auto next = static_cast<std::uint8_t>(input[index + part]);
                if ((next & 0xC0U) != 0x80U) return false;
                codePoint = (codePoint << 6U) | (next & 0x3FU);
            }
            if ((count == 2U && codePoint < 0x80U) ||
                (count == 3U && codePoint < 0x800U) ||
                (count == 4U && codePoint < 0x10000U) ||
                codePoint == 0U || codePoint > 0x10FFFFU ||
                (codePoint >= 0xD800U && codePoint <= 0xDFFFU)) return false;
            if (codePoint <= 0xFFFFU) {
                output.push_back(static_cast<char16_t>(codePoint));
            } else {
                codePoint -= 0x10000U;
                output.push_back(static_cast<char16_t>(0xD800U + (codePoint >> 10U)));
                output.push_back(static_cast<char16_t>(0xDC00U + (codePoint & 0x3FFU)));
            }
            index += count;
        }
    } catch (...) {
        output.clear();
        return false;
    }
    return true;
}

bool writeFindDataW(
    Memory64& memory, std::uint64_t output,
    const VirtualFileEntry& entry) noexcept {
    constexpr std::size_t kFindDataSize = 592U;
    constexpr std::size_t kFileNameOffset = 44U;
    if (output == 0U || !memory.canWrite(output, kFindDataSize)) return false;
    std::u16string fileName;
    if (!utf8ToUtf16(entry.name, fileName)) return false;
    if (fileName.size() > 259U) fileName.resize(259U);
    std::array<std::uint8_t, kFindDataSize> bytes{};
    const auto store32 = [&bytes](std::size_t offset, std::uint32_t value) {
        for (std::size_t part = 0U; part < 4U; ++part) {
            bytes[offset + part] = static_cast<std::uint8_t>(value >> (part * 8U));
        }
    };
    store32(0U, entry.attributes);
    store32(28U, static_cast<std::uint32_t>(entry.size >> 32U));
    store32(32U, static_cast<std::uint32_t>(entry.size));
    for (std::size_t index = 0U; index < fileName.size(); ++index) {
        const auto unit = static_cast<std::uint16_t>(fileName[index]);
        bytes[kFileNameOffset + index * 2U] = static_cast<std::uint8_t>(unit);
        bytes[kFileNameOffset + index * 2U + 1U] =
            static_cast<std::uint8_t>(unit >> 8U);
    }
    return memory.writeBytes(output, bytes);
}

bool writeFindStreamDataW(
    Memory64& memory, std::uint64_t output,
    const VirtualFileEntry& entry) noexcept {
    constexpr std::size_t kFindStreamDataSize = 600U;
    if (output == 0U || !memory.canWrite(output, kFindStreamDataSize)) return false;
    std::array<std::uint8_t, kFindStreamDataSize> bytes{};
    for (std::size_t part = 0U; part < 8U; ++part) {
        bytes[part] = static_cast<std::uint8_t>(entry.size >> (part * 8U));
    }
    constexpr std::array<char16_t, 8U> kDefaultStreamName{
        u':', u':', u'$', u'D', u'A', u'T', u'A', static_cast<char16_t>(0U)};
    for (std::size_t index = 0U; index < kDefaultStreamName.size(); ++index) {
        const auto unit = static_cast<std::uint16_t>(kDefaultStreamName[index]);
        bytes[8U + index * 2U] = static_cast<std::uint8_t>(unit);
        bytes[9U + index * 2U] = static_cast<std::uint8_t>(unit >> 8U);
    }
    return memory.writeBytes(output, bytes);
}

} // namespace

Win32ApiInstallResult64 registerFileWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    Memory64& memory,
    Win32ApiEnvironment64& environment,
    VirtualFileSystem& fileSystem,
    std::uint64_t thunkBase) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    if (thunkBase == 0U || thunkBase % kThunkStride != 0U ||
        thunkBase > kMaximumUserAddress ||
        kThunkBytes > kMaximumUserAddress + 1U - thunkBase) {
        result.error = "Invalid x64 file API thunk range";
        return result;
    }

    constexpr std::array<const char*, kFileWin32Api64Count> names{
        "CreateFileA", "CreateFileW", "ReadFile", "WriteFile",
        "GetFileSize", "GetFileSizeEx", "SetFilePointer",
        "SetEndOfFile", "FlushFileBuffers", "GetFileType",
        "GetFileAttributesA", "GetFileAttributesW",
        "SetFileAttributesA", "SetFileAttributesW",
        "CreateDirectoryA", "CreateDirectoryW",
        "RemoveDirectoryA", "RemoveDirectoryW",
        "DeleteFileA", "DeleteFileW",
        "CopyFileA", "CopyFileW", "MoveFileA", "MoveFileW",
        "GetFileInformationByHandle", "SetFileTime", "FindClose",
        "FindFirstFileW", "FindNextFileW", "GetTempPathW",
        "GetDiskFreeSpaceExW", "GetDiskFreeSpaceW",
        "GetLogicalDriveStringsW",
        "FindFirstStreamW", "FindNextStreamW"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        const auto address = thunkBase + index * kThunkStride;
        if (dispatcher.hasHandler(address) ||
            registry.resolve("kernel32.dll", symbol).status == ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status == ApiLookupStatus::found) {
            result.error = "Duplicate x64 file API registration";
            return result;
        }
    }

    if (!memory.map(thunkBase, static_cast<std::size_t>(kThunkBytes),
                    {true, true, false})) {
        result.error = "Could not map x64 file API thunks";
        return result;
    }
    struct MappingGuard {
        Memory64& memory;
        std::uint64_t base;
        bool active{true};
        ~MappingGuard() {
            if (active) {
                static_cast<void>(memory.unmap(
                    base, static_cast<std::size_t>(kThunkBytes)));
            }
        }
    } mapping{memory, thunkBase};

    std::vector<std::uint8_t> code;
    try {
        code.assign(static_cast<std::size_t>(kThunkBytes), 0x90U);
    } catch (...) {
        result.error = "Could not allocate x64 file API thunk bytes";
        return result;
    }
    for (std::size_t index = 0U; index < names.size(); ++index) {
        code[index * kThunkStride] = 0x0FU;
        code[index * kThunkStride + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, code) ||
        !memory.protect(thunkBase, static_cast<std::size_t>(kThunkBytes),
                        {true, false, true})) {
        result.error = "Could not initialize x64 file API thunks";
        return result;
    }

    const auto makeCreateFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::uint64_t disposition = 0U, attributes = 0U, templateFile = 0U;
            if (!readStackArgument(state, guestMemory, 0x28U, disposition) ||
                !readStackArgument(state, guestMemory, 0x30U, attributes) ||
                !readStackArgument(state, guestMemory, 0x38U, templateFile)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, kInvalidFileHandle64);
                return true;
            }
            if (argument(state, 3U) != 0U || templateFile != 0U ||
                disposition > std::numeric_limits<std::uint32_t>::max() ||
                (static_cast<std::uint32_t>(attributes) &
                 kFileFlagOverlapped) != 0U) {
                environment.setLastError(
                    (static_cast<std::uint32_t>(attributes) &
                     kFileFlagOverlapped) != 0U
                        ? kErrorNotSupported : kErrorInvalidParameter);
                setReturnValue(state, kInvalidFileHandle64);
                return true;
            }
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, kInvalidFileHandle64);
                return true;
            }
            std::uint32_t handle = kInvalidFileHandle;
            std::uint32_t error = 0U;
            if (!fileSystem.createFile(path,
                    static_cast<std::uint32_t>(argument(state, 1U)),
                    static_cast<std::uint32_t>(argument(state, 2U)),
                    static_cast<std::uint32_t>(disposition), handle, error)) {
                environment.setLastError(error);
                setReturnValue(state, kInvalidFileHandle64);
                return true;
            }
            if (error != 0U) environment.setLastError(error);
            setReturnValue(state, handle);
            return true;
        };
    };
    const auto createFileA = makeCreateFile(false);
    const auto createFileW = makeCreateFile(true);

    const auto readFile = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto buffer = argument(state, 1U);
        const auto requested = argument(state, 2U);
        const auto bytesReadAddress = argument(state, 3U);
        std::uint64_t overlapped = 0U;
        if (!readStackArgument(state, guestMemory, 0x28U, overlapped) ||
            rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            requested > kMaximumTransferBytes || bytesReadAddress == 0U ||
            !guestMemory.canWrite(bytesReadAddress, sizeof(std::uint32_t)) ||
            (requested != 0U && (buffer == 0U ||
             !guestMemory.canWrite(buffer, static_cast<std::size_t>(requested))))) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        if (overlapped != 0U) {
            environment.setLastError(kErrorNotSupported);
            setReturnValue(state, 0U);
            return true;
        }
        try {
            std::vector<std::uint8_t> bytes(static_cast<std::size_t>(requested));
            std::uint32_t count = 0U, error = 0U;
            if (!fileSystem.readFile(static_cast<std::uint32_t>(rawHandle),
                    bytes, count, error)) {
                environment.setLastError(error);
                setReturnValue(state, 0U);
                return true;
            }
            if (count != 0U && !guestMemory.writeBytes(buffer,
                    std::span<const std::uint8_t>(bytes.data(), count))) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            if (!write32(guestMemory, bytesReadAddress, count)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
        } catch (...) {
            environment.setLastError(kErrorNotEnoughMemory);
            setReturnValue(state, 0U);
        }
        return true;
    };

    const auto writeFile = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto buffer = argument(state, 1U);
        const auto requested = argument(state, 2U);
        const auto bytesWrittenAddress = argument(state, 3U);
        std::uint64_t overlapped = 0U;
        if (!readStackArgument(state, guestMemory, 0x28U, overlapped) ||
            rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            requested > kMaximumTransferBytes || bytesWrittenAddress == 0U ||
            !guestMemory.canWrite(bytesWrittenAddress, sizeof(std::uint32_t)) ||
            (requested != 0U && (buffer == 0U ||
             !guestMemory.canRead(buffer, static_cast<std::size_t>(requested))))) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        if (overlapped != 0U) {
            environment.setLastError(kErrorNotSupported);
            setReturnValue(state, 0U);
            return true;
        }
        try {
            std::vector<std::uint8_t> bytes(static_cast<std::size_t>(requested));
            if (!bytes.empty() && !guestMemory.readBytes(buffer, bytes)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t count = 0U, error = 0U;
            if (!fileSystem.writeFile(static_cast<std::uint32_t>(rawHandle),
                    bytes, count, error)) {
                environment.setLastError(error);
                setReturnValue(state, 0U);
                return true;
            }
            if (!write32(guestMemory, bytesWrittenAddress, count)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
        } catch (...) {
            environment.setLastError(kErrorNotEnoughMemory);
            setReturnValue(state, 0U);
        }
        return true;
    };

    const auto getFileSize = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto highAddress = argument(state, 1U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            (highAddress != 0U &&
             !guestMemory.canWrite(highAddress, sizeof(std::uint32_t)))) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        std::uint32_t size = 0U, error = 0U;
        if (!fileSystem.getFileSize(static_cast<std::uint32_t>(rawHandle), size, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        if (highAddress != 0U && !write32(guestMemory, highAddress, 0U)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        setReturnValue(state, size);
        return true;
    };

    const auto getFileSizeEx = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            output == 0U || !guestMemory.canWrite(output, sizeof(std::uint64_t))) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        VirtualFileInformation information{};
        std::uint32_t error = 0U;
        if (!fileSystem.getFileInformation(
                static_cast<std::uint32_t>(rawHandle), information, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0U);
            return true;
        }
        if (!guestMemory.write64(output, information.size)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto setFilePointer = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto highAddress = argument(state, 2U);
        const auto method = argument(state, 3U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            method > std::numeric_limits<std::uint32_t>::max() ||
            (highAddress != 0U &&
             !guestMemory.canRead(highAddress, sizeof(std::uint32_t)) &&
             !guestMemory.canWrite(highAddress, sizeof(std::uint32_t)))) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        const auto low = static_cast<std::uint32_t>(argument(state, 1U));
        std::int64_t distance = static_cast<std::int32_t>(low);
        if (highAddress != 0U) {
            std::uint32_t high = 0U;
            if (!read32(guestMemory, highAddress, high)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0xFFFFFFFFU);
                return true;
            }
            const auto combined =
                (static_cast<std::uint64_t>(high) << 32U) | low;
            distance = std::bit_cast<std::int64_t>(combined);
            if (!guestMemory.canWrite(highAddress, sizeof(std::uint32_t))) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0xFFFFFFFFU);
                return true;
            }
        }
        std::uint64_t position = 0U;
        std::uint32_t error = 0U;
        if (!fileSystem.setFilePointer(static_cast<std::uint32_t>(rawHandle),
                distance, static_cast<std::uint32_t>(method), position, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        if (highAddress != 0U && !write32(guestMemory, highAddress,
                static_cast<std::uint32_t>(position >> 32U))) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        setReturnValue(state, static_cast<std::uint32_t>(position));
        return true;
    };

    const auto setEndOfFile = [&fileSystem, &environment](
        CpuState64& state, Memory64&) {
        const auto handle = argument(state, 0U);
        std::uint32_t error = 0U;
        const bool success = handle <= std::numeric_limits<std::uint32_t>::max() &&
            fileSystem.setEndOfFile(static_cast<std::uint32_t>(handle), error);
        if (!success) environment.setLastError(
            error == 0U ? kErrorInvalidHandle : error);
        setReturnValue(state, success ? 1U : 0U);
        return true;
    };

    const auto flushFileBuffers = [&fileSystem, &environment](
        CpuState64& state, Memory64&) {
        const auto handle = argument(state, 0U);
        std::uint32_t error = 0U;
        const bool success = handle <= std::numeric_limits<std::uint32_t>::max() &&
            fileSystem.flushFileBuffers(static_cast<std::uint32_t>(handle), error);
        if (!success) environment.setLastError(
            error == 0U ? kErrorInvalidHandle : error);
        setReturnValue(state, success ? 1U : 0U);
        return true;
    };

    const auto getFileType = [&fileSystem, &environment](
        CpuState64& state, Memory64&) {
        const auto handle = argument(state, 0U);
        std::uint32_t type = kFileTypeUnknown, error = 0U;
        const bool success = handle <= std::numeric_limits<std::uint32_t>::max() &&
            fileSystem.getFileType(static_cast<std::uint32_t>(handle), type, error);
        if (!success) environment.setLastError(
            error == 0U ? kErrorInvalidHandle : error);
        setReturnValue(state, success ? type : kFileTypeUnknown);
        return true;
    };

    const auto makeGetFileAttributes = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, kInvalidFileAttributes);
                return true;
            }
            std::uint32_t attributes = kInvalidFileAttributes, error = 0U;
            if (!fileSystem.getFileAttributes(path, attributes, error)) {
                environment.setLastError(error);
                setReturnValue(state, kInvalidFileAttributes);
                return true;
            }
            setReturnValue(state, attributes);
            return true;
        };
    };
    const auto getFileAttributesA = makeGetFileAttributes(false);
    const auto getFileAttributesW = makeGetFileAttributes(true);

    const auto makeSetFileAttributes = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.setFileAttributes(
                path, static_cast<std::uint32_t>(argument(state, 1U)), error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto setFileAttributesA = makeSetFileAttributes(false);
    const auto setFileAttributesW = makeSetFileAttributes(true);

    const auto makeCreateDirectory = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            if (argument(state, 1U) != 0U) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.createDirectory(path, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto createDirectoryA = makeCreateDirectory(false);
    const auto createDirectoryW = makeCreateDirectory(true);

    const auto makeRemoveDirectory = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.removeDirectory(path, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto removeDirectoryA = makeRemoveDirectory(false);
    const auto removeDirectoryW = makeRemoveDirectory(true);

    const auto makeDeleteFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.deleteFile(path, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto deleteFileA = makeDeleteFile(false);
    const auto deleteFileW = makeDeleteFile(true);

    const auto makeCopyFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string source, destination;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, source) ||
                !readGuestPath(guestMemory, argument(state, 1U), wide, destination)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.copyFile(
                source, destination, argument(state, 2U) != 0U, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto copyFileA = makeCopyFile(false);
    const auto copyFileW = makeCopyFile(true);

    const auto makeMoveFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string source, destination;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, source) ||
                !readGuestPath(guestMemory, argument(state, 1U), wide, destination)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.moveFile(source, destination, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto moveFileA = makeMoveFile(false);
    const auto moveFileW = makeMoveFile(true);

    const auto getFileInformationByHandle =
        [&fileSystem, &environment](CpuState64& state, Memory64& guestMemory) {
            const auto rawHandle = argument(state, 0U);
            const auto output = argument(state, 1U);
            if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
                output == 0U || !guestMemory.canWrite(output, 52U)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            VirtualFileInformation information{};
            std::uint32_t error = 0U;
            if (!fileSystem.getFileInformation(
                    static_cast<std::uint32_t>(rawHandle), information, error)) {
                environment.setLastError(error);
                setReturnValue(state, 0U);
                return true;
            }
            std::array<std::uint8_t, 52U> bytes{};
            const auto store32 = [&bytes](std::size_t offset, std::uint32_t value) {
                for (std::size_t part = 0U; part < 4U; ++part) {
                    bytes[offset + part] =
                        static_cast<std::uint8_t>(value >> (part * 8U));
                }
            };
            const auto store64 = [&bytes](std::size_t offset, std::uint64_t value) {
                for (std::size_t part = 0U; part < 8U; ++part) {
                    bytes[offset + part] =
                        static_cast<std::uint8_t>(value >> (part * 8U));
                }
            };
            store32(0U, information.attributes);
            store64(4U, information.creationTime);
            store64(12U, information.lastAccessTime);
            store64(20U, information.lastWriteTime);
            store32(28U, 0x57434F4DU);
            store32(32U, static_cast<std::uint32_t>(information.size >> 32U));
            store32(36U, static_cast<std::uint32_t>(information.size));
            store32(40U, 1U);
            store32(44U, static_cast<std::uint32_t>(information.fileIndex >> 32U));
            store32(48U, static_cast<std::uint32_t>(information.fileIndex));
            if (!guestMemory.writeBytes(output, bytes)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
            return true;
        };

    const auto setFileTime = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto creationAddress = argument(state, 1U);
        const auto accessAddress = argument(state, 2U);
        const auto writeAddress = argument(state, 3U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
            environment.setLastError(kErrorInvalidHandle);
            setReturnValue(state, 0U);
            return true;
        }
        std::uint64_t creation = 0U, access = 0U, write = 0U;
        if ((creationAddress != 0U && !guestMemory.read64(creationAddress, creation)) ||
            (accessAddress != 0U && !guestMemory.read64(accessAddress, access)) ||
            (writeAddress != 0U && !guestMemory.read64(writeAddress, write))) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool success = fileSystem.setFileTimes(
            static_cast<std::uint32_t>(rawHandle),
            creationAddress != 0U, creation,
            accessAddress != 0U, access,
            writeAddress != 0U, write, error);
        if (!success) environment.setLastError(error);
        setReturnValue(state, success ? 1U : 0U);
        return true;
    };

    const auto findFirstFileW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        std::string pattern;
        const auto output = argument(state, 1U);
        if (!readGuestPath(guestMemory, argument(state, 0U), true, pattern) ||
            output == 0U || !guestMemory.canWrite(output, 592U)) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        std::uint32_t searchHandle = 0U, error = 0U;
        VirtualFileEntry entry{};
        if (!fileSystem.findFirstFile(pattern, searchHandle, entry, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        if (!writeFindDataW(guestMemory, output, entry)) {
            std::uint32_t closeError = 0U;
            static_cast<void>(fileSystem.closeFindHandle(searchHandle, closeError));
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        setReturnValue(state, searchHandle);
        return true;
    };

    const auto findNextFileW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            output == 0U || !guestMemory.canWrite(output, 592U)) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        VirtualFileEntry entry{};
        std::uint32_t error = 0U;
        if (!fileSystem.findNextFile(
                static_cast<std::uint32_t>(rawHandle), entry, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0U);
            return true;
        }
        if (!writeFindDataW(guestMemory, output, entry)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto findClose = [&fileSystem, &environment](
        CpuState64& state, Memory64&) {
        const auto rawHandle = argument(state, 0U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
            environment.setLastError(kErrorInvalidHandle);
            setReturnValue(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool success = fileSystem.closeFindHandle(
            static_cast<std::uint32_t>(rawHandle), error);
        if (!success) environment.setLastError(error);
        setReturnValue(state, success ? 1U : 0U);
        return true;
    };

    const auto findFirstStreamW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        std::string path;
        const auto output = argument(state, 2U);
        if (argument(state, 1U) != 0U || argument(state, 3U) != 0U ||
            !readGuestPath(guestMemory, argument(state, 0U), true, path) ||
            output == 0U || !guestMemory.canWrite(output, 600U)) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        std::uint32_t searchHandle = 0U, error = 0U;
        VirtualFileEntry entry{};
        if (!fileSystem.findFirstFile(path, searchHandle, entry, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        if (!writeFindStreamDataW(guestMemory, output, entry)) {
            std::uint32_t closeError = 0U;
            static_cast<void>(fileSystem.closeFindHandle(searchHandle, closeError));
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        setReturnValue(state, searchHandle);
        return true;
    };

    const auto findNextStreamW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            output == 0U || !guestMemory.canWrite(output, 600U)) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        VirtualFileEntry entry{};
        std::uint32_t error = 0U;
        if (!fileSystem.findNextFile(
                static_cast<std::uint32_t>(rawHandle), entry, error)) {
            environment.setLastError(error == kErrorNoMoreFiles ? 38U : error);
            setReturnValue(state, 0U);
            return true;
        }
        if (!writeFindStreamDataW(guestMemory, output, entry)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto getTempPathW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        constexpr std::array<std::uint8_t, 18U> kTempPath{
            'C', 0U, ':', 0U, '\\', 0U, 'T', 0U, 'e', 0U,
            'm', 0U, 'p', 0U, '\\', 0U, 0U, 0U};
        constexpr std::uint32_t kRequiredCharacters = 9U;
        const auto bufferLength = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (bufferLength != 0U && output == 0U) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        if (bufferLength >= kRequiredCharacters) {
            if (!guestMemory.writeBytes(output, kTempPath)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            if (!fileSystem.createDirectory("C:/Temp", error) &&
                error != kErrorAlreadyExists) {
                environment.setLastError(error);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, kRequiredCharacters - 1U);
            return true;
        }
        setReturnValue(state, kRequiredCharacters);
        return true;
    };

    const auto getDiskFreeSpaceExW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto pathAddress = argument(state, 0U);
        if (pathAddress != 0U) {
            std::string path;
            if (!readGuestPath(guestMemory, pathAddress, true, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
        }
        const auto capacity = static_cast<std::uint64_t>(fileSystem.maximumFileBytes());
        const auto used = static_cast<std::uint64_t>(fileSystem.usedFileBytes());
        const auto available = capacity > used ? capacity - used : 0U;
        const std::array<std::uint64_t, 3U> outputs{
            argument(state, 1U), argument(state, 2U), argument(state, 3U)};
        const std::array<std::uint64_t, 3U> values{available, capacity, available};
        for (std::size_t index = 0U; index < outputs.size(); ++index) {
            if (outputs[index] != 0U &&
                !guestMemory.write64(outputs[index], values[index])) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto getDiskFreeSpaceW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        std::uint64_t totalClustersAddress = 0U;
        if (!readStackArgument(state, guestMemory, 0x28U, totalClustersAddress)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        const auto pathAddress = argument(state, 0U);
        if (pathAddress != 0U) {
            std::string path;
            if (!readGuestPath(guestMemory, pathAddress, true, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
        }
        constexpr std::uint32_t sectorsPerCluster = 8U;
        constexpr std::uint32_t bytesPerSector = 512U;
        constexpr std::uint64_t bytesPerCluster =
            static_cast<std::uint64_t>(sectorsPerCluster) * bytesPerSector;
        const auto capacity = static_cast<std::uint64_t>(fileSystem.maximumFileBytes());
        const auto used = static_cast<std::uint64_t>(fileSystem.usedFileBytes());
        const auto available = capacity > used ? capacity - used : 0U;
        const auto totalClusters = static_cast<std::uint32_t>(capacity / bytesPerCluster);
        const auto freeClusters = static_cast<std::uint32_t>(available / bytesPerCluster);
        if (argument(state, 1U) == 0U || argument(state, 2U) == 0U ||
            argument(state, 3U) == 0U || totalClustersAddress == 0U ||
            !write32(guestMemory, argument(state, 1U), sectorsPerCluster) ||
            !write32(guestMemory, argument(state, 2U), bytesPerSector) ||
            !write32(guestMemory, argument(state, 3U), freeClusters) ||
            !write32(guestMemory, totalClustersAddress, totalClusters)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto getLogicalDriveStringsW = [&environment](
        CpuState64& state, Memory64& guestMemory) {
        constexpr std::array<std::uint8_t, 10U> drives{
            'C', 0U, ':', 0U, '\\', 0U, 0U, 0U, 0U, 0U};
        constexpr std::uint64_t requiredCharacters = 5U;
        const auto capacity = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (capacity < requiredCharacters) {
            setReturnValue(state, requiredCharacters);
            return true;
        }
        if (output == 0U || !guestMemory.writeBytes(output, drives)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 4U);
        return true;
    };

    const std::array<ApiDefinition, kFileWin32Api64Count> definitions{{
        {"CreateFileA", createFileA}, {"CreateFileW", createFileW},
        {"ReadFile", readFile}, {"WriteFile", writeFile},
        {"GetFileSize", getFileSize}, {"GetFileSizeEx", getFileSizeEx},
        {"SetFilePointer", setFilePointer}, {"SetEndOfFile", setEndOfFile},
        {"FlushFileBuffers", flushFileBuffers}, {"GetFileType", getFileType},
        {"GetFileAttributesA", getFileAttributesA},
        {"GetFileAttributesW", getFileAttributesW},
        {"SetFileAttributesA", setFileAttributesA},
        {"SetFileAttributesW", setFileAttributesW},
        {"CreateDirectoryA", createDirectoryA},
        {"CreateDirectoryW", createDirectoryW},
        {"RemoveDirectoryA", removeDirectoryA},
        {"RemoveDirectoryW", removeDirectoryW},
        {"DeleteFileA", deleteFileA}, {"DeleteFileW", deleteFileW},
        {"CopyFileA", copyFileA}, {"CopyFileW", copyFileW},
        {"MoveFileA", moveFileA}, {"MoveFileW", moveFileW},
        {"GetFileInformationByHandle", getFileInformationByHandle},
        {"SetFileTime", setFileTime}, {"FindClose", findClose},
        {"FindFirstFileW", findFirstFileW}, {"FindNextFileW", findNextFileW},
        {"GetTempPathW", getTempPathW},
        {"GetDiskFreeSpaceExW", getDiskFreeSpaceExW},
        {"GetDiskFreeSpaceW", getDiskFreeSpaceW},
        {"GetLogicalDriveStringsW", getLogicalDriveStringsW},
        {"FindFirstStreamW", findFirstStreamW},
        {"FindNextStreamW", findNextStreamW}
    }};

    const bool hadKernel32 = registry.hasModule("kernel32.dll");
    const bool hadKernelbase = registry.hasModule("kernelbase.dll");
    std::array<bool, kFileWin32Api64Count> dispatcherAdded{};
    std::array<bool, kFileWin32Api64Count> kernel32Added{};
    std::array<bool, kFileWin32Api64Count> kernelbaseAdded{};
    const auto rollback = [&]() {
        for (std::size_t index = 0U; index < definitions.size(); ++index) {
            const auto address = thunkBase + index * kThunkStride;
            if (dispatcherAdded[index]) {
                static_cast<void>(dispatcher.unregisterHandler(address));
            }
            if (kernel32Added[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernel32.dll", definitions[index].name, address));
            }
            if (kernelbaseAdded[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernelbase.dll", definitions[index].name, address));
            }
        }
        if (!hadKernel32) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernel32.dll"));
        }
        if (!hadKernelbase) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernelbase.dll"));
        }
        static_cast<void>(memory.unmap(thunkBase,
            static_cast<std::size_t>(kThunkBytes)));
    };

    try {
        for (std::size_t index = 0U; index < definitions.size(); ++index) {
            const auto address = thunkBase + index * kThunkStride;
            dispatcherAdded[index] =
                dispatcher.registerHandler(address, definitions[index].handler);
            if (!dispatcherAdded[index]) throw 0;
            kernel32Added[index] = registry.registerFunction(
                "kernel32.dll", definitions[index].name, address);
            if (!kernel32Added[index]) throw 0;
            kernelbaseAdded[index] = registry.registerFunction(
                "kernelbase.dll", definitions[index].name, address);
            if (!kernelbaseAdded[index]) throw 0;
        }
    } catch (...) {
        rollback();
        result.error = "Could not register x64 file API handlers; registrations were rolled back";
        return result;
    }

    mapping.active = false;
    result.success = true;
    result.apiCount = kFileWin32Api64Count;
    return result;
}

} // namespace wincompat::runtime
, u'D', u'A', u'T', u'A', u'\0'};
    for (std::size_t index = 0U; index < kDefaultStreamName.size(); ++index) {
        const auto unit = static_cast<std::uint16_t>(kDefaultStreamName[index]);
        bytes[8U + index * 2U] = static_cast<std::uint8_t>(unit);
        bytes[9U + index * 2U] = static_cast<std::uint8_t>(unit >> 8U);
    }
    return memory.writeBytes(output, bytes);
}

struct ApiDefinition {
    const char* name;
    GuestApiHandler64 handler;
};

} // namespace

Win32ApiInstallResult64 registerFileWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    Memory64& memory,
    Win32ApiEnvironment64& environment,
    VirtualFileSystem& fileSystem,
    std::uint64_t thunkBase) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    if (thunkBase == 0U || thunkBase % kThunkStride != 0U ||
        thunkBase > kMaximumUserAddress ||
        kThunkBytes > kMaximumUserAddress + 1U - thunkBase) {
        result.error = "Invalid x64 file API thunk range";
        return result;
    }

    constexpr std::array<const char*, kFileWin32Api64Count> names{
        "CreateFileA", "CreateFileW", "ReadFile", "WriteFile",
        "GetFileSize", "GetFileSizeEx", "SetFilePointer",
        "SetEndOfFile", "FlushFileBuffers", "GetFileType",
        "GetFileAttributesA", "GetFileAttributesW",
        "SetFileAttributesA", "SetFileAttributesW",
        "CreateDirectoryA", "CreateDirectoryW",
        "RemoveDirectoryA", "RemoveDirectoryW",
        "DeleteFileA", "DeleteFileW",
        "CopyFileA", "CopyFileW", "MoveFileA", "MoveFileW",
        "GetFileInformationByHandle", "SetFileTime", "FindClose",
        "FindFirstFileW", "FindNextFileW", "GetTempPathW",
        "GetDiskFreeSpaceExW", "GetDiskFreeSpaceW",
        "GetLogicalDriveStringsW"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        const auto address = thunkBase + index * kThunkStride;
        if (dispatcher.hasHandler(address) ||
            registry.resolve("kernel32.dll", symbol).status == ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status == ApiLookupStatus::found) {
            result.error = "Duplicate x64 file API registration";
            return result;
        }
    }

    if (!memory.map(thunkBase, static_cast<std::size_t>(kThunkBytes),
                    {true, true, false})) {
        result.error = "Could not map x64 file API thunks";
        return result;
    }
    struct MappingGuard {
        Memory64& memory;
        std::uint64_t base;
        bool active{true};
        ~MappingGuard() {
            if (active) {
                static_cast<void>(memory.unmap(
                    base, static_cast<std::size_t>(kThunkBytes)));
            }
        }
    } mapping{memory, thunkBase};

    std::vector<std::uint8_t> code;
    try {
        code.assign(static_cast<std::size_t>(kThunkBytes), 0x90U);
    } catch (...) {
        result.error = "Could not allocate x64 file API thunk bytes";
        return result;
    }
    for (std::size_t index = 0U; index < names.size(); ++index) {
        code[index * kThunkStride] = 0x0FU;
        code[index * kThunkStride + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, code) ||
        !memory.protect(thunkBase, static_cast<std::size_t>(kThunkBytes),
                        {true, false, true})) {
        result.error = "Could not initialize x64 file API thunks";
        return result;
    }

    const auto makeCreateFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::uint64_t disposition = 0U, attributes = 0U, templateFile = 0U;
            if (!readStackArgument(state, guestMemory, 0x28U, disposition) ||
                !readStackArgument(state, guestMemory, 0x30U, attributes) ||
                !readStackArgument(state, guestMemory, 0x38U, templateFile)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, kInvalidFileHandle64);
                return true;
            }
            if (argument(state, 3U) != 0U || templateFile != 0U ||
                disposition > std::numeric_limits<std::uint32_t>::max() ||
                (static_cast<std::uint32_t>(attributes) &
                 kFileFlagOverlapped) != 0U) {
                environment.setLastError(
                    (static_cast<std::uint32_t>(attributes) &
                     kFileFlagOverlapped) != 0U
                        ? kErrorNotSupported : kErrorInvalidParameter);
                setReturnValue(state, kInvalidFileHandle64);
                return true;
            }
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, kInvalidFileHandle64);
                return true;
            }
            std::uint32_t handle = kInvalidFileHandle;
            std::uint32_t error = 0U;
            if (!fileSystem.createFile(path,
                    static_cast<std::uint32_t>(argument(state, 1U)),
                    static_cast<std::uint32_t>(argument(state, 2U)),
                    static_cast<std::uint32_t>(disposition), handle, error)) {
                environment.setLastError(error);
                setReturnValue(state, kInvalidFileHandle64);
                return true;
            }
            if (error != 0U) environment.setLastError(error);
            setReturnValue(state, handle);
            return true;
        };
    };
    const auto createFileA = makeCreateFile(false);
    const auto createFileW = makeCreateFile(true);

    const auto readFile = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto buffer = argument(state, 1U);
        const auto requested = argument(state, 2U);
        const auto bytesReadAddress = argument(state, 3U);
        std::uint64_t overlapped = 0U;
        if (!readStackArgument(state, guestMemory, 0x28U, overlapped) ||
            rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            requested > kMaximumTransferBytes || bytesReadAddress == 0U ||
            !guestMemory.canWrite(bytesReadAddress, sizeof(std::uint32_t)) ||
            (requested != 0U && (buffer == 0U ||
             !guestMemory.canWrite(buffer, static_cast<std::size_t>(requested))))) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        if (overlapped != 0U) {
            environment.setLastError(kErrorNotSupported);
            setReturnValue(state, 0U);
            return true;
        }
        try {
            std::vector<std::uint8_t> bytes(static_cast<std::size_t>(requested));
            std::uint32_t count = 0U, error = 0U;
            if (!fileSystem.readFile(static_cast<std::uint32_t>(rawHandle),
                    bytes, count, error)) {
                environment.setLastError(error);
                setReturnValue(state, 0U);
                return true;
            }
            if (count != 0U && !guestMemory.writeBytes(buffer,
                    std::span<const std::uint8_t>(bytes.data(), count))) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            if (!write32(guestMemory, bytesReadAddress, count)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
        } catch (...) {
            environment.setLastError(kErrorNotEnoughMemory);
            setReturnValue(state, 0U);
        }
        return true;
    };

    const auto writeFile = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto buffer = argument(state, 1U);
        const auto requested = argument(state, 2U);
        const auto bytesWrittenAddress = argument(state, 3U);
        std::uint64_t overlapped = 0U;
        if (!readStackArgument(state, guestMemory, 0x28U, overlapped) ||
            rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            requested > kMaximumTransferBytes || bytesWrittenAddress == 0U ||
            !guestMemory.canWrite(bytesWrittenAddress, sizeof(std::uint32_t)) ||
            (requested != 0U && (buffer == 0U ||
             !guestMemory.canRead(buffer, static_cast<std::size_t>(requested))))) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        if (overlapped != 0U) {
            environment.setLastError(kErrorNotSupported);
            setReturnValue(state, 0U);
            return true;
        }
        try {
            std::vector<std::uint8_t> bytes(static_cast<std::size_t>(requested));
            if (!bytes.empty() && !guestMemory.readBytes(buffer, bytes)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t count = 0U, error = 0U;
            if (!fileSystem.writeFile(static_cast<std::uint32_t>(rawHandle),
                    bytes, count, error)) {
                environment.setLastError(error);
                setReturnValue(state, 0U);
                return true;
            }
            if (!write32(guestMemory, bytesWrittenAddress, count)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
        } catch (...) {
            environment.setLastError(kErrorNotEnoughMemory);
            setReturnValue(state, 0U);
        }
        return true;
    };

    const auto getFileSize = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto highAddress = argument(state, 1U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            (highAddress != 0U &&
             !guestMemory.canWrite(highAddress, sizeof(std::uint32_t)))) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        std::uint32_t size = 0U, error = 0U;
        if (!fileSystem.getFileSize(static_cast<std::uint32_t>(rawHandle), size, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        if (highAddress != 0U && !write32(guestMemory, highAddress, 0U)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        setReturnValue(state, size);
        return true;
    };

    const auto getFileSizeEx = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            output == 0U || !guestMemory.canWrite(output, sizeof(std::uint64_t))) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        VirtualFileInformation information{};
        std::uint32_t error = 0U;
        if (!fileSystem.getFileInformation(
                static_cast<std::uint32_t>(rawHandle), information, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0U);
            return true;
        }
        if (!guestMemory.write64(output, information.size)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto setFilePointer = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto highAddress = argument(state, 2U);
        const auto method = argument(state, 3U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            method > std::numeric_limits<std::uint32_t>::max() ||
            (highAddress != 0U &&
             !guestMemory.canRead(highAddress, sizeof(std::uint32_t)) &&
             !guestMemory.canWrite(highAddress, sizeof(std::uint32_t)))) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        const auto low = static_cast<std::uint32_t>(argument(state, 1U));
        std::int64_t distance = static_cast<std::int32_t>(low);
        if (highAddress != 0U) {
            std::uint32_t high = 0U;
            if (!read32(guestMemory, highAddress, high)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0xFFFFFFFFU);
                return true;
            }
            const auto combined =
                (static_cast<std::uint64_t>(high) << 32U) | low;
            distance = std::bit_cast<std::int64_t>(combined);
            if (!guestMemory.canWrite(highAddress, sizeof(std::uint32_t))) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0xFFFFFFFFU);
                return true;
            }
        }
        std::uint64_t position = 0U;
        std::uint32_t error = 0U;
        if (!fileSystem.setFilePointer(static_cast<std::uint32_t>(rawHandle),
                distance, static_cast<std::uint32_t>(method), position, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        if (highAddress != 0U && !write32(guestMemory, highAddress,
                static_cast<std::uint32_t>(position >> 32U))) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        setReturnValue(state, static_cast<std::uint32_t>(position));
        return true;
    };

    const auto setEndOfFile = [&fileSystem, &environment](
        CpuState64& state, Memory64&) {
        const auto handle = argument(state, 0U);
        std::uint32_t error = 0U;
        const bool success = handle <= std::numeric_limits<std::uint32_t>::max() &&
            fileSystem.setEndOfFile(static_cast<std::uint32_t>(handle), error);
        if (!success) environment.setLastError(
            error == 0U ? kErrorInvalidHandle : error);
        setReturnValue(state, success ? 1U : 0U);
        return true;
    };

    const auto flushFileBuffers = [&fileSystem, &environment](
        CpuState64& state, Memory64&) {
        const auto handle = argument(state, 0U);
        std::uint32_t error = 0U;
        const bool success = handle <= std::numeric_limits<std::uint32_t>::max() &&
            fileSystem.flushFileBuffers(static_cast<std::uint32_t>(handle), error);
        if (!success) environment.setLastError(
            error == 0U ? kErrorInvalidHandle : error);
        setReturnValue(state, success ? 1U : 0U);
        return true;
    };

    const auto getFileType = [&fileSystem, &environment](
        CpuState64& state, Memory64&) {
        const auto handle = argument(state, 0U);
        std::uint32_t type = kFileTypeUnknown, error = 0U;
        const bool success = handle <= std::numeric_limits<std::uint32_t>::max() &&
            fileSystem.getFileType(static_cast<std::uint32_t>(handle), type, error);
        if (!success) environment.setLastError(
            error == 0U ? kErrorInvalidHandle : error);
        setReturnValue(state, success ? type : kFileTypeUnknown);
        return true;
    };

    const auto makeGetFileAttributes = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, kInvalidFileAttributes);
                return true;
            }
            std::uint32_t attributes = kInvalidFileAttributes, error = 0U;
            if (!fileSystem.getFileAttributes(path, attributes, error)) {
                environment.setLastError(error);
                setReturnValue(state, kInvalidFileAttributes);
                return true;
            }
            setReturnValue(state, attributes);
            return true;
        };
    };
    const auto getFileAttributesA = makeGetFileAttributes(false);
    const auto getFileAttributesW = makeGetFileAttributes(true);

    const auto makeSetFileAttributes = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.setFileAttributes(
                path, static_cast<std::uint32_t>(argument(state, 1U)), error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto setFileAttributesA = makeSetFileAttributes(false);
    const auto setFileAttributesW = makeSetFileAttributes(true);

    const auto makeCreateDirectory = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            if (argument(state, 1U) != 0U) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.createDirectory(path, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto createDirectoryA = makeCreateDirectory(false);
    const auto createDirectoryW = makeCreateDirectory(true);

    const auto makeRemoveDirectory = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.removeDirectory(path, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto removeDirectoryA = makeRemoveDirectory(false);
    const auto removeDirectoryW = makeRemoveDirectory(true);

    const auto makeDeleteFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string path;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.deleteFile(path, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto deleteFileA = makeDeleteFile(false);
    const auto deleteFileW = makeDeleteFile(true);

    const auto makeCopyFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string source, destination;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, source) ||
                !readGuestPath(guestMemory, argument(state, 1U), wide, destination)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.copyFile(
                source, destination, argument(state, 2U) != 0U, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto copyFileA = makeCopyFile(false);
    const auto copyFileW = makeCopyFile(true);

    const auto makeMoveFile = [&fileSystem, &environment](bool wide) {
        return [&fileSystem, &environment, wide](CpuState64& state, Memory64& guestMemory) {
            std::string source, destination;
            if (!readGuestPath(guestMemory, argument(state, 0U), wide, source) ||
                !readGuestPath(guestMemory, argument(state, 1U), wide, destination)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            const bool success = fileSystem.moveFile(source, destination, error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        };
    };
    const auto moveFileA = makeMoveFile(false);
    const auto moveFileW = makeMoveFile(true);

    const auto getFileInformationByHandle =
        [&fileSystem, &environment](CpuState64& state, Memory64& guestMemory) {
            const auto rawHandle = argument(state, 0U);
            const auto output = argument(state, 1U);
            if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
                output == 0U || !guestMemory.canWrite(output, 52U)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            VirtualFileInformation information{};
            std::uint32_t error = 0U;
            if (!fileSystem.getFileInformation(
                    static_cast<std::uint32_t>(rawHandle), information, error)) {
                environment.setLastError(error);
                setReturnValue(state, 0U);
                return true;
            }
            std::array<std::uint8_t, 52U> bytes{};
            const auto store32 = [&bytes](std::size_t offset, std::uint32_t value) {
                for (std::size_t part = 0U; part < 4U; ++part) {
                    bytes[offset + part] =
                        static_cast<std::uint8_t>(value >> (part * 8U));
                }
            };
            const auto store64 = [&bytes](std::size_t offset, std::uint64_t value) {
                for (std::size_t part = 0U; part < 8U; ++part) {
                    bytes[offset + part] =
                        static_cast<std::uint8_t>(value >> (part * 8U));
                }
            };
            store32(0U, information.attributes);
            store64(4U, information.creationTime);
            store64(12U, information.lastAccessTime);
            store64(20U, information.lastWriteTime);
            store32(28U, 0x57434F4DU);
            store32(32U, static_cast<std::uint32_t>(information.size >> 32U));
            store32(36U, static_cast<std::uint32_t>(information.size));
            store32(40U, 1U);
            store32(44U, static_cast<std::uint32_t>(information.fileIndex >> 32U));
            store32(48U, static_cast<std::uint32_t>(information.fileIndex));
            if (!guestMemory.writeBytes(output, bytes)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, 1U);
            return true;
        };

    const auto setFileTime = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto creationAddress = argument(state, 1U);
        const auto accessAddress = argument(state, 2U);
        const auto writeAddress = argument(state, 3U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
            environment.setLastError(kErrorInvalidHandle);
            setReturnValue(state, 0U);
            return true;
        }
        std::uint64_t creation = 0U, access = 0U, write = 0U;
        if ((creationAddress != 0U && !guestMemory.read64(creationAddress, creation)) ||
            (accessAddress != 0U && !guestMemory.read64(accessAddress, access)) ||
            (writeAddress != 0U && !guestMemory.read64(writeAddress, write))) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool success = fileSystem.setFileTimes(
            static_cast<std::uint32_t>(rawHandle),
            creationAddress != 0U, creation,
            accessAddress != 0U, access,
            writeAddress != 0U, write, error);
        if (!success) environment.setLastError(error);
        setReturnValue(state, success ? 1U : 0U);
        return true;
    };

    const auto findFirstFileW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        std::string pattern;
        const auto output = argument(state, 1U);
        if (!readGuestPath(guestMemory, argument(state, 0U), true, pattern) ||
            output == 0U || !guestMemory.canWrite(output, 592U)) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        std::uint32_t searchHandle = 0U, error = 0U;
        VirtualFileEntry entry{};
        if (!fileSystem.findFirstFile(pattern, searchHandle, entry, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        if (!writeFindDataW(guestMemory, output, entry)) {
            std::uint32_t closeError = 0U;
            static_cast<void>(fileSystem.closeFindHandle(searchHandle, closeError));
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0xFFFFFFFFU);
            return true;
        }
        setReturnValue(state, searchHandle);
        return true;
    };

    const auto findNextFileW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto rawHandle = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max() ||
            output == 0U || !guestMemory.canWrite(output, 592U)) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        VirtualFileEntry entry{};
        std::uint32_t error = 0U;
        if (!fileSystem.findNextFile(
                static_cast<std::uint32_t>(rawHandle), entry, error)) {
            environment.setLastError(error);
            setReturnValue(state, 0U);
            return true;
        }
        if (!writeFindDataW(guestMemory, output, entry)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto findClose = [&fileSystem, &environment](
        CpuState64& state, Memory64&) {
        const auto rawHandle = argument(state, 0U);
        if (rawHandle > std::numeric_limits<std::uint32_t>::max()) {
            environment.setLastError(kErrorInvalidHandle);
            setReturnValue(state, 0U);
            return true;
        }
        std::uint32_t error = 0U;
        const bool success = fileSystem.closeFindHandle(
            static_cast<std::uint32_t>(rawHandle), error);
        if (!success) environment.setLastError(error);
        setReturnValue(state, success ? 1U : 0U);
        return true;
    };

    const auto getTempPathW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        constexpr std::array<std::uint8_t, 18U> kTempPath{
            'C', 0U, ':', 0U, '\\', 0U, 'T', 0U, 'e', 0U,
            'm', 0U, 'p', 0U, '\\', 0U, 0U, 0U};
        constexpr std::uint32_t kRequiredCharacters = 9U;
        const auto bufferLength = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (bufferLength != 0U && output == 0U) {
            environment.setLastError(kErrorInvalidParameter);
            setReturnValue(state, 0U);
            return true;
        }
        if (bufferLength >= kRequiredCharacters) {
            if (!guestMemory.writeBytes(output, kTempPath)) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
            std::uint32_t error = 0U;
            if (!fileSystem.createDirectory("C:/Temp", error) &&
                error != kErrorAlreadyExists) {
                environment.setLastError(error);
                setReturnValue(state, 0U);
                return true;
            }
            setReturnValue(state, kRequiredCharacters - 1U);
            return true;
        }
        setReturnValue(state, kRequiredCharacters);
        return true;
    };

    const auto getDiskFreeSpaceExW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        const auto pathAddress = argument(state, 0U);
        if (pathAddress != 0U) {
            std::string path;
            if (!readGuestPath(guestMemory, pathAddress, true, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
        }
        const auto capacity = static_cast<std::uint64_t>(fileSystem.maximumFileBytes());
        const auto used = static_cast<std::uint64_t>(fileSystem.usedFileBytes());
        const auto available = capacity > used ? capacity - used : 0U;
        const std::array<std::uint64_t, 3U> outputs{
            argument(state, 1U), argument(state, 2U), argument(state, 3U)};
        const std::array<std::uint64_t, 3U> values{available, capacity, available};
        for (std::size_t index = 0U; index < outputs.size(); ++index) {
            if (outputs[index] != 0U &&
                !guestMemory.write64(outputs[index], values[index])) {
                environment.setLastError(kErrorNoAccess);
                setReturnValue(state, 0U);
                return true;
            }
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto getDiskFreeSpaceW = [&fileSystem, &environment](
        CpuState64& state, Memory64& guestMemory) {
        std::uint64_t totalClustersAddress = 0U;
        if (!readStackArgument(state, guestMemory, 0x28U, totalClustersAddress)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        const auto pathAddress = argument(state, 0U);
        if (pathAddress != 0U) {
            std::string path;
            if (!readGuestPath(guestMemory, pathAddress, true, path)) {
                environment.setLastError(kErrorInvalidParameter);
                setReturnValue(state, 0U);
                return true;
            }
        }
        constexpr std::uint32_t sectorsPerCluster = 8U;
        constexpr std::uint32_t bytesPerSector = 512U;
        constexpr std::uint64_t bytesPerCluster =
            static_cast<std::uint64_t>(sectorsPerCluster) * bytesPerSector;
        const auto capacity = static_cast<std::uint64_t>(fileSystem.maximumFileBytes());
        const auto used = static_cast<std::uint64_t>(fileSystem.usedFileBytes());
        const auto available = capacity > used ? capacity - used : 0U;
        const auto totalClusters = static_cast<std::uint32_t>(capacity / bytesPerCluster);
        const auto freeClusters = static_cast<std::uint32_t>(available / bytesPerCluster);
        if (argument(state, 1U) == 0U || argument(state, 2U) == 0U ||
            argument(state, 3U) == 0U || totalClustersAddress == 0U ||
            !write32(guestMemory, argument(state, 1U), sectorsPerCluster) ||
            !write32(guestMemory, argument(state, 2U), bytesPerSector) ||
            !write32(guestMemory, argument(state, 3U), freeClusters) ||
            !write32(guestMemory, totalClustersAddress, totalClusters)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 1U);
        return true;
    };

    const auto getLogicalDriveStringsW = [&environment](
        CpuState64& state, Memory64& guestMemory) {
        constexpr std::array<std::uint8_t, 10U> drives{
            'C', 0U, ':', 0U, '\\', 0U, 0U, 0U, 0U, 0U};
        constexpr std::uint64_t requiredCharacters = 5U;
        const auto capacity = argument(state, 0U);
        const auto output = argument(state, 1U);
        if (capacity < requiredCharacters) {
            setReturnValue(state, requiredCharacters);
            return true;
        }
        if (output == 0U || !guestMemory.writeBytes(output, drives)) {
            environment.setLastError(kErrorNoAccess);
            setReturnValue(state, 0U);
            return true;
        }
        setReturnValue(state, 4U);
        return true;
    };

    const std::array<ApiDefinition, kFileWin32Api64Count> definitions{{
        {"CreateFileA", createFileA}, {"CreateFileW", createFileW},
        {"ReadFile", readFile}, {"WriteFile", writeFile},
        {"GetFileSize", getFileSize}, {"GetFileSizeEx", getFileSizeEx},
        {"SetFilePointer", setFilePointer}, {"SetEndOfFile", setEndOfFile},
        {"FlushFileBuffers", flushFileBuffers}, {"GetFileType", getFileType},
        {"GetFileAttributesA", getFileAttributesA},
        {"GetFileAttributesW", getFileAttributesW},
        {"SetFileAttributesA", setFileAttributesA},
        {"SetFileAttributesW", setFileAttributesW},
        {"CreateDirectoryA", createDirectoryA},
        {"CreateDirectoryW", createDirectoryW},
        {"RemoveDirectoryA", removeDirectoryA},
        {"RemoveDirectoryW", removeDirectoryW},
        {"DeleteFileA", deleteFileA}, {"DeleteFileW", deleteFileW},
        {"CopyFileA", copyFileA}, {"CopyFileW", copyFileW},
        {"MoveFileA", moveFileA}, {"MoveFileW", moveFileW},
        {"GetFileInformationByHandle", getFileInformationByHandle},
        {"SetFileTime", setFileTime}, {"FindClose", findClose},
        {"FindFirstFileW", findFirstFileW}, {"FindNextFileW", findNextFileW},
        {"GetTempPathW", getTempPathW},
        {"GetDiskFreeSpaceExW", getDiskFreeSpaceExW},
        {"GetDiskFreeSpaceW", getDiskFreeSpaceW},
        {"GetLogicalDriveStringsW", getLogicalDriveStringsW}
    }};

    const bool hadKernel32 = registry.hasModule("kernel32.dll");
    const bool hadKernelbase = registry.hasModule("kernelbase.dll");
    std::array<bool, kFileWin32Api64Count> dispatcherAdded{};
    std::array<bool, kFileWin32Api64Count> kernel32Added{};
    std::array<bool, kFileWin32Api64Count> kernelbaseAdded{};
    const auto rollback = [&]() {
        for (std::size_t index = 0U; index < definitions.size(); ++index) {
            const auto address = thunkBase + index * kThunkStride;
            if (dispatcherAdded[index]) {
                static_cast<void>(dispatcher.unregisterHandler(address));
            }
            if (kernel32Added[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernel32.dll", definitions[index].name, address));
            }
            if (kernelbaseAdded[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernelbase.dll", definitions[index].name, address));
            }
        }
        if (!hadKernel32) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernel32.dll"));
        }
        if (!hadKernelbase) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernelbase.dll"));
        }
        static_cast<void>(memory.unmap(thunkBase,
            static_cast<std::size_t>(kThunkBytes)));
    };

    try {
        for (std::size_t index = 0U; index < definitions.size(); ++index) {
            const auto address = thunkBase + index * kThunkStride;
            dispatcherAdded[index] =
                dispatcher.registerHandler(address, definitions[index].handler);
            if (!dispatcherAdded[index]) throw 0;
            kernel32Added[index] = registry.registerFunction(
                "kernel32.dll", definitions[index].name, address);
            if (!kernel32Added[index]) throw 0;
            kernelbaseAdded[index] = registry.registerFunction(
                "kernelbase.dll", definitions[index].name, address);
            if (!kernelbaseAdded[index]) throw 0;
        }
    } catch (...) {
        rollback();
        result.error = "Could not register x64 file API handlers; registrations were rolled back";
        return result;
    }

    mapping.active = false;
    result.success = true;
    result.apiCount = kFileWin32Api64Count;
    return result;
}

} // namespace wincompat::runtime
