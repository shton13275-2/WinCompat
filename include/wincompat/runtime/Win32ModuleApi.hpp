#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/pe/PEImage.hpp"
#include "wincompat/pe/PELoader.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace wincompat::runtime {

inline constexpr std::size_t kModuleWin32ApiCount = 5U;
inline constexpr std::uint32_t kErrorModuleNotFound = 126U;
inline constexpr std::uint32_t kErrorProcedureNotFound = 127U;
inline constexpr std::uint32_t kErrorBadExeFormat = 193U;
inline constexpr std::uint32_t kErrorInsufficientBuffer = 122U;
inline constexpr std::uint32_t kErrorDllInitFailed = 1114U;

// Loads PE32 DLL images and recursively discovers dependencies in the
// importing DLL's virtual folder, then the virtual filesystem root. A
// nonzero DLL entry point requires a configured bounded execution context.
struct GuestLoadedModuleInfo32 {
    std::string baseName;
    std::string fullName;
    std::uint32_t imageBase{0U};
    std::uint32_t entryPoint{0U};
    std::uint32_t imageSize{0U};
};

using RegisterModuleStaticTlsCallback32 = std::function<bool(
    std::uint32_t, const pe::TlsDirectory32&, std::uint32_t&, std::uint32_t&)>;
using UnregisterModuleStaticTlsCallback32 =
    std::function<void(std::uint32_t)>;

class GuestModuleManager {
public:
    GuestModuleManager(cpu::Memory32& memory,
                       VirtualFileSystem& fileSystem,
                       ApiRegistry& registry) noexcept;

    [[nodiscard]] bool loadLibrary(std::string_view path,
                                   std::uint32_t& moduleHandle,
                                   std::uint32_t& error);
    [[nodiscard]] bool freeLibrary(std::uint32_t moduleHandle,
                                   std::uint32_t& error);
    // Delivers DLL_THREAD_ATTACH to modules loaded at thread creation time.
    // A failed notification rolls back every notification already delivered.
    [[nodiscard]] bool notifyThreadAttached(
        std::uint32_t threadId, std::uint32_t& error);
    // Delivers DLL_THREAD_DETACH before the thread's TEB and TLS blocks are freed.
    void notifyThreadDetached(std::uint32_t threadId) noexcept;
    [[nodiscard]] bool getModuleHandle(std::string_view moduleName,
                                       std::uint32_t& moduleHandle,
                                       std::uint32_t& error) const;
    [[nodiscard]] bool getProcAddress(
        std::uint32_t moduleHandle,
        const pe::ImportedSymbol& symbol,
        std::uint32_t& procedureAddress,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] bool getModuleFileName(
        std::uint32_t moduleHandle,
        std::span<char> destination,
        std::uint32_t& length,
        std::uint32_t& error) const noexcept;

    [[nodiscard]] std::size_t loadedModuleCount() const noexcept;
    [[nodiscard]] std::vector<GuestLoadedModuleInfo32>
    snapshotLoadedModules() const;
    [[nodiscard]] std::vector<GuestCodeRegion32>
    snapshotExecutableCodeRegions() const;

    // Called after a successful transaction changes the set of mapped DLLs.
    // Callback failures are isolated from the already-committed DLL operation.
    void setModuleListChangedCallback(std::function<void()> callback) noexcept;
    // Installs process-owned static TLS registration hooks. Registration runs
    // after image mapping/import binding and before DllMain PROCESS_ATTACH;
    // unregistration runs after DllMain PROCESS_DETACH and before unmapping.
    void setModuleStaticTlsCallbacks(
        RegisterModuleStaticTlsCallback32 registerCallback,
        UnregisterModuleStaticTlsCallback32 unregisterCallback) noexcept;
    // Enables DllMain execution on the guest stack through registered API
    // thunks. The instruction limit must be between 1 and 1,000,000.
    [[nodiscard]] bool configureDllEntryExecution(
        cpu::Stack32& stack,
        const GuestApiDispatcher& dispatcher,
        std::uint64_t instructionLimit = 10000U,
        std::function<std::uint32_t()> fsBaseProvider = {},
        std::function<cpu::Stack32*()> stackProvider = {}) noexcept;

private:
    struct LoadedModule {
        std::string name;
        std::string path;
        pe::LoadedImage32 image;
        pe::ImageMetadata metadata;
        std::vector<std::uint8_t> file;
        std::uint32_t sizeOfHeaders{0U};
        std::vector<pe::ExportedSymbol> exports;
        std::vector<std::string> dependencies;
        pe::TlsDirectory32 tlsDirectory;
        bool hasTlsDirectory{false};
        bool staticTlsRegistered{false};
        std::uint32_t referenceCount{0U};
    };

    [[nodiscard]] static std::string moduleNameFromPath(
        std::string_view path);
    [[nodiscard]] const LoadedModule* findByHandle(
        std::uint32_t handle) const noexcept;
    [[nodiscard]] const LoadedModule* findByName(
        std::string_view moduleName) const;
    [[nodiscard]] bool loadLibraryInternal(
        std::string_view path,
        std::uint32_t& moduleHandle,
        std::uint32_t& error,
        std::vector<std::string>& transactionModules);
    void rollbackLoadedModule(std::string_view moduleName) noexcept;
    void notifyModuleListChanged() noexcept;
    [[nodiscard]] bool runDllEntryPoint(
        const LoadedModule& module,
        std::uint32_t reason,
        bool& accepted,
        std::uint32_t& error) noexcept;
    [[nodiscard]] bool runDllTlsCallbacks(
        const LoadedModule& module,
        std::uint32_t reason,
        bool reverseOrder,
        std::uint32_t& error) noexcept;
    void detachThreadFromModule(
        const LoadedModule& module, std::uint32_t threadId) noexcept;
    [[nodiscard]] bool resolveExportAddress(
        std::string_view moduleName,
        const pe::ImportedSymbol& symbol,
        std::uint32_t& address,
        std::uint32_t& error,
        std::vector<std::string>& resolutionPath) const;
    [[nodiscard]] bool mapImage(
        std::span<const std::uint8_t> file,
        const pe::ImageMetadata& metadata,
        pe::LoadedImage32& loaded,
        std::uint32_t& error);
    void rollbackImage(const pe::ImageMetadata& metadata,
                       const pe::LoadedImage32& loaded) noexcept;

    cpu::Memory32* memory_{nullptr};
    VirtualFileSystem* fileSystem_{nullptr};
    ApiRegistry* registry_{nullptr};
    cpu::Stack32* dllEntryStack_{nullptr};
    const GuestApiDispatcher* dllEntryDispatcher_{nullptr};
    std::uint64_t dllEntryInstructionLimit_{10000U};
    std::function<std::uint32_t()> dllEntryFsBaseProvider_;
    std::function<cpu::Stack32*()> dllEntryStackProvider_;
    bool dllEntryCallbackActive_{false};
    bool unloading_{false};
    std::vector<LoadedModule> modules_;
    std::function<void()> moduleListChangedCallback_;
    std::unordered_map<std::uint32_t, std::vector<std::uint32_t>>
        threadAttachedModuleBases_;
    RegisterModuleStaticTlsCallback32 registerModuleStaticTlsCallback_;
    UnregisterModuleStaticTlsCallback32 unregisterModuleStaticTlsCallback_;
};

[[nodiscard]] Win32ApiInstallResult registerModuleWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestModuleManager& moduleManager,
    std::uint32_t thunkBase);

} // namespace wincompat::runtime
