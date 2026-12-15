#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/pe/PELoader64.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <span>
#include <vector>

namespace wincompat::runtime {

class GuestPebLoaderLists64;

inline constexpr std::uint32_t kErrorModuleNotFound64 = 126U;
inline constexpr std::uint32_t kErrorProcedureNotFound64 = 127U;
inline constexpr std::uint32_t kErrorInvalidParameter64 = 87U;
inline constexpr std::uint32_t kErrorInsufficientBuffer64 = 122U;

struct GuestLoadedModuleInfo64 {
    std::string baseName;
    std::string fullName;
    std::uint64_t imageBase{0U};
    std::uint64_t entryPoint{0U};
    std::uint32_t imageSize{0U};
    bool hasTlsDirectory{false};
    pe::TlsDirectory64 tlsDirectory{};
};

// Bounded PE32+ DLL mapper. This stage maps dependencies and binds imports;
// it deliberately does not execute x64 DllMain or guest code.
class GuestModuleManager64 {
public:
    GuestModuleManager64(cpu::Memory64& memory,
                         VirtualFileSystem& fileSystem,
                         ApiRegistry& registry) noexcept;

    void attachPebLoaderLists(
        const std::shared_ptr<GuestPebLoaderLists64>& lists) noexcept;
    // The process image is not a DLL mapping, but participates in module queries.
    void registerMainExecutable(const GuestLoadedModuleInfo64& info);
    void clearMainExecutable() noexcept;
    [[nodiscard]] bool loadLibrary(std::string_view path,
                                   std::uint64_t& moduleHandle,
                                   std::string& error);
    // Query-only equivalents of GetModuleHandle/GetProcAddress. These never
    // load a module and never return an address for an unknown handle.
    [[nodiscard]] bool getModuleHandle(std::string_view moduleName,
                                       std::uint64_t& moduleHandle,
                                       std::uint32_t& error) const;
    [[nodiscard]] bool getModuleFileName(std::uint64_t moduleHandle,
                                         std::string& fileName,
                                         std::uint32_t& error) const;
    [[nodiscard]] bool getProcAddress(
        std::uint64_t moduleHandle,
        const pe::ImportedSymbol& symbol,
        std::uint64_t& procedureAddress,
        std::uint32_t& error) const;
    [[nodiscard]] bool loadDependenciesForImage(
        std::string_view importerPath,
        std::span<const std::uint8_t> file,
        const pe::LoadedImage64& image,
        std::string& error);
    [[nodiscard]] std::vector<GuestCodeRegion64>
    snapshotExecutableRegions() const;
    [[nodiscard]] std::size_t loadedModuleCount() const noexcept;
    // Releases every mapped DLL and its export namespace. The caller must
    // execute process/thread detach notifications before calling this method.
    // Unloads one DLL only when no other loaded module depends on it.
    // Process/thread detach notifications remain the caller's responsibility.
    [[nodiscard]] bool unloadLibrary(std::string_view path,
                                     std::string& error);
    [[nodiscard]] bool unloadAllModules(std::string& error);
    [[nodiscard]] std::vector<GuestLoadedModuleInfo64>
    snapshotLoadedModules() const;
    // Returns a deterministic dependency-first order. Cycles are handled by
    // visiting each module once; this does not execute module entry points.
    [[nodiscard]] std::vector<GuestLoadedModuleInfo64>
    snapshotInitializationOrder() const;

private:
    struct LoadedModule {
        GuestLoadedModuleInfo64 info;
        pe::LoadedImage64 image;
        pe::ImageMetadata metadata;
        std::vector<std::uint8_t> file;
        std::vector<std::string> dependencies;
        bool loading{true};
    };

    [[nodiscard]] static std::string moduleNameFromPath(std::string_view path);
    [[nodiscard]] LoadedModule* findByName(std::string_view name) noexcept;
    [[nodiscard]] bool loadLibraryInternal(
        std::string_view path, std::uint64_t& handle, std::string& error,
        std::vector<std::string>& transaction);
    [[nodiscard]] bool resolveDependencyPath(
        std::string_view importerPath, std::string_view dependency,
        std::string& resolvedPath,
        std::vector<std::uint8_t>& bytes) const;
    void rollbackTransaction(const std::vector<std::string>& transaction) noexcept;
    bool unmapModule(LoadedModule& module) noexcept;

    cpu::Memory64* memory_{nullptr};
    VirtualFileSystem* fileSystem_{nullptr};
    ApiRegistry* registry_{nullptr};
    std::weak_ptr<GuestPebLoaderLists64> pebLoaderLists_;
    GuestLoadedModuleInfo64 mainExecutable_{};
    bool hasMainExecutable_{false};
    std::vector<LoadedModule> modules_;
};

} // namespace wincompat::runtime
