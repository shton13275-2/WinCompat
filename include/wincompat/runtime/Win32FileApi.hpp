#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace wincompat::runtime {

class GuestThreadScheduler32;
class GuestSyncObjectManager;
class GuestProcessManager32;
class GuestProcessEnvironment32;

inline constexpr std::uint32_t kGenericRead = 0x80000000U;
inline constexpr std::uint32_t kGenericWrite = 0x40000000U;
inline constexpr std::uint32_t kFileShareRead = 0x00000001U;
inline constexpr std::uint32_t kFileShareWrite = 0x00000002U;
inline constexpr std::uint32_t kFileShareDelete = 0x00000004U;
inline constexpr std::uint32_t kFileShareMask =
    kFileShareRead | kFileShareWrite | kFileShareDelete;

inline constexpr std::uint32_t kCreateNew = 1U;
inline constexpr std::uint32_t kCreateAlways = 2U;
inline constexpr std::uint32_t kOpenExisting = 3U;
inline constexpr std::uint32_t kOpenAlways = 4U;
inline constexpr std::uint32_t kTruncateExisting = 5U;

inline constexpr std::uint32_t kFileBegin = 0U;
inline constexpr std::uint32_t kFileCurrent = 1U;
inline constexpr std::uint32_t kFileEnd = 2U;

inline constexpr std::uint32_t kInvalidFileHandle = 0xFFFFFFFFU;
inline constexpr std::uint32_t kInvalidFileAttributes = 0xFFFFFFFFU;
inline constexpr std::uint32_t kFileAttributeReadOnly = 0x00000001U;
inline constexpr std::uint32_t kFileAttributeHidden = 0x00000002U;
inline constexpr std::uint32_t kFileAttributeDirectory = 0x00000010U;
inline constexpr std::uint32_t kFileAttributeSystem = 0x00000004U;
inline constexpr std::uint32_t kFileAttributeArchive = 0x00000020U;
inline constexpr std::uint32_t kFileAttributeNormal = 0x00000080U;
inline constexpr std::uint32_t kFileAttributeTemporary = 0x00000100U;
inline constexpr std::uint32_t kErrorFileNotFound = 2U;
inline constexpr std::uint32_t kErrorPathNotFound = 3U;
inline constexpr std::uint32_t kErrorAccessDenied = 5U;
inline constexpr std::uint32_t kErrorInvalidHandle = 6U;
inline constexpr std::uint32_t kErrorSharingViolation = 32U;
inline constexpr std::uint32_t kErrorFileExists = 80U;
inline constexpr std::uint32_t kErrorAlreadyExists = 183U;
inline constexpr std::uint32_t kErrorDirectoryNotEmpty = 145U;
inline constexpr std::uint32_t kErrorNoMoreFiles = 18U;
inline constexpr std::uint32_t kErrorNoUnicodeTranslation = 1113U;
inline constexpr std::uint32_t kErrorFilenameExcedRange = 206U;
inline constexpr std::uint32_t kErrorNoAccess = 998U;
inline constexpr std::uint32_t kFileTypeUnknown = 0U;
inline constexpr std::uint32_t kFileTypeDisk = 1U;
inline constexpr std::size_t kFileWin32ApiCount = 50U;

struct VirtualFileEntry {
    std::string name;
    std::uint32_t attributes{0U};
    std::uint64_t size{0U};
};

struct VirtualFileInformation {
    std::uint32_t attributes{0U};
    std::uint64_t creationTime{0U};
    std::uint64_t lastAccessTime{0U};
    std::uint64_t lastWriteTime{0U};
    std::uint64_t size{0U};
    std::uint64_t fileIndex{0U};
};

// A bounded, in-memory file namespace for guest processes. Paths are
// case-insensitive and never resolve to host filesystem paths.
class VirtualFileSystem {
public:
    explicit VirtualFileSystem(
        std::size_t maximumFileBytes = 16U * 1024U * 1024U) noexcept;

    [[nodiscard]] bool createFile(
        std::string_view path,
        std::uint32_t desiredAccess,
        std::uint32_t shareMode,
        std::uint32_t creationDisposition,
        std::uint32_t& handle,
        std::uint32_t& error) noexcept;

    // Preserve the original VFS call shape for existing runtime components.
    // The legacy overload uses an exclusive (share mode zero) open.
    [[nodiscard]] bool createFile(
        std::string_view path,
        std::uint32_t desiredAccess,
        std::uint32_t creationDisposition,
        std::uint32_t& handle,
        std::uint32_t& error) noexcept {
        return createFile(
            path, desiredAccess, 0U, creationDisposition, handle, error);
    }

    [[nodiscard]] bool readFile(
        std::uint32_t handle,
        std::span<std::uint8_t> destination,
        std::uint32_t& bytesRead,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool writeFile(
        std::uint32_t handle,
        std::span<const std::uint8_t> source,
        std::uint32_t& bytesWritten,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool closeHandle(
        std::uint32_t handle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool getFileSize(
        std::uint32_t handle,
        std::uint32_t& size,
        std::uint32_t& error) const noexcept;

    [[nodiscard]] bool setEndOfFile(
        std::uint32_t handle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool flushFileBuffers(
        std::uint32_t handle,
        std::uint32_t& error) const noexcept;

    [[nodiscard]] bool getFileType(
        std::uint32_t handle,
        std::uint32_t& type,
        std::uint32_t& error) const noexcept;

    [[nodiscard]] bool getFileInformation(
        std::uint32_t handle,
        VirtualFileInformation& information,
        std::uint32_t& error) const noexcept;

    [[nodiscard]] bool getFileTimes(
        std::uint32_t handle,
        std::uint64_t& creationTime,
        std::uint64_t& lastAccessTime,
        std::uint64_t& lastWriteTime,
        std::uint32_t& error) const noexcept;

    [[nodiscard]] bool setFileTimes(
        std::uint32_t handle,
        bool setCreationTime,
        std::uint64_t creationTime,
        bool setLastAccessTime,
        std::uint64_t lastAccessTime,
        bool setLastWriteTime,
        std::uint64_t lastWriteTime,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool setFilePointer(
        std::uint32_t handle,
        std::int64_t distance,
        std::uint32_t moveMethod,
        std::uint64_t& newPosition,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool readWholeFile(
        std::string_view path,
        std::vector<std::uint8_t>& bytes,
        std::string& normalizedPath) const noexcept;

    [[nodiscard]] bool getFileAttributes(
        std::string_view path,
        std::uint32_t& attributes,
        std::uint32_t& error) const noexcept;

    [[nodiscard]] bool setFileAttributes(
        std::string_view path,
        std::uint32_t attributes,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool createDirectory(
        std::string_view path,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool removeDirectory(
        std::string_view path,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool deleteFile(
        std::string_view path,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool copyFile(
        std::string_view sourcePath,
        std::string_view destinationPath,
        bool failIfExists,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool moveFile(
        std::string_view sourcePath,
        std::string_view destinationPath,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool findFirstFile(
        std::string_view pattern,
        std::uint32_t& searchHandle,
        VirtualFileEntry& firstEntry,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool findNextFile(
        std::uint32_t searchHandle,
        VirtualFileEntry& entry,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool closeFindHandle(
        std::uint32_t searchHandle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] std::size_t fileCount() const noexcept;
    [[nodiscard]] std::size_t openHandleCount() const noexcept;
    [[nodiscard]] std::size_t maximumFileBytes() const noexcept;
    [[nodiscard]] std::size_t usedFileBytes() const noexcept;

private:
    struct OpenFile {
        std::string path;
        std::uint32_t desiredAccess{0U};
        std::uint32_t shareMode{0U};
        std::uint64_t position{0U};
    };

    struct FindState {
        std::vector<VirtualFileEntry> entries;
        std::size_t nextIndex{0U};
    };

    struct FileTimes {
        std::uint64_t creationTime{0U};
        std::uint64_t lastAccessTime{0U};
        std::uint64_t lastWriteTime{0U};
    };

    [[nodiscard]] static bool normalizePath(
        std::string_view path,
        std::string& normalized) noexcept;

    [[nodiscard]] std::uint32_t allocateHandle() noexcept;
    [[nodiscard]] bool directoryExistsNormalized(
        std::string_view path) const noexcept;
    [[nodiscard]] bool directoryHasChildrenNormalized(
        std::string_view path) const noexcept;

    std::size_t maximumFileBytes_;
    std::uint32_t nextHandle_{0x10000U};
    std::unordered_map<std::string, std::vector<std::uint8_t>> files_;
    std::unordered_map<std::string, std::uint32_t> attributes_;
    std::unordered_map<std::string, FileTimes> fileTimes_;
    std::unordered_set<std::string> directories_;
    std::unordered_map<std::uint32_t, OpenFile> handles_;
    std::unordered_map<std::uint32_t, FindState> findHandles_;
};

[[nodiscard]] Win32ApiInstallResult registerFileWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    VirtualFileSystem& fileSystem,
    std::uint32_t thunkBase,
    GuestThreadScheduler32* threadScheduler = nullptr,
    GuestSyncObjectManager* syncObjects = nullptr,
    GuestProcessManager32* processManager = nullptr,
    GuestProcessEnvironment32* processEnvironment = nullptr);

} // namespace wincompat::runtime
