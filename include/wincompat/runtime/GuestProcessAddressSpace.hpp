#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/cpu/X86Interpreter.hpp"
#include "wincompat/pe/PELoader.hpp"
#include "wincompat/runtime/ImportBinder.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wincompat::runtime {

class GuestModuleManager;
class VirtualFileSystem;

struct GuestProcessAddressSpaceOptions32 {
    std::size_t memoryCapacityBytes{16U * 1024U * 1024U};
    std::uint32_t primaryStackBase{0x7FF00000U};
    std::uint32_t primaryStackSize{64U * 1024U};
    pe::PE32LoadOptions imageOptions{};
};

// Owns one process's guest memory, mapped main image, and primary stack.
// Each instance has a separate Memory32 object, so equal guest virtual
// addresses in different processes never refer to the same host storage.
class GuestProcessAddressSpace32 {
public:
    explicit GuestProcessAddressSpace32(
        const GuestProcessAddressSpaceOptions32& options = {});

    GuestProcessAddressSpace32(const GuestProcessAddressSpace32&) = delete;
    GuestProcessAddressSpace32& operator=(
        const GuestProcessAddressSpace32&) = delete;
    GuestProcessAddressSpace32(GuestProcessAddressSpace32&&) = delete;
    GuestProcessAddressSpace32& operator=(
        GuestProcessAddressSpace32&&) = delete;

    // Loads one PE32 executable and reserves the primary guest stack.
    // An address-space instance is intentionally one-shot: a failed or
    // successful load cannot be followed by another load attempt.
    [[nodiscard]] bool loadExecutable(
        std::span<const std::uint8_t> executableBytes);

    // Resolves the main executable IAT against exports already registered for
    // this process. A failed bind leaves the IAT unchanged and may be retried.
    [[nodiscard]] ImportBindResult bindImports(const ApiRegistry& registry);

    // Loads each DLL named by the main executable's import table. The
    // executable's virtual folder is searched before the virtual root.
    // GuestModuleManager recursively loads each imported DLL's dependencies.
    [[nodiscard]] ImportBindResult loadDependenciesAndBindImports(
        VirtualFileSystem& fileSystem,
        GuestModuleManager& moduleManager,
        std::string_view executablePath,
        const ApiRegistry& registry);

    // Releases explicit DLL references acquired by the dependency loader.
    // Call during process teardown while the module manager is still alive.
    [[nodiscard]] bool releaseImportedDependencies(
        GuestModuleManager& moduleManager,
        std::uint32_t& error);

    [[nodiscard]] bool ready() const noexcept;
    [[nodiscard]] bool executionReady() const noexcept;
    [[nodiscard]] bool importsBound() const noexcept;
    [[nodiscard]] std::size_t boundImportCount() const noexcept;
    [[nodiscard]] bool loadAttempted() const noexcept;
    [[nodiscard]] const std::string& error() const noexcept;

    [[nodiscard]] cpu::Memory32& memory() noexcept;
    [[nodiscard]] const cpu::Memory32& memory() const noexcept;

    [[nodiscard]] cpu::Stack32* primaryStack() noexcept;
    [[nodiscard]] const cpu::Stack32* primaryStack() const noexcept;

    [[nodiscard]] const pe::LoadedImage32& mainImage() const noexcept;
    [[nodiscard]] std::uint32_t mainImageSize() const noexcept;
    [[nodiscard]] const pe::TlsDirectoryResult& mainTlsDirectory() const noexcept;
    [[nodiscard]] cpu::CpuState32 initialCpuState() const noexcept;

private:
    GuestProcessAddressSpaceOptions32 options_;
    cpu::Memory32 memory_;
    pe::LoadedImage32 mainImage_;
    std::uint32_t mainImageSize_{0U};
    pe::TlsDirectoryResult mainTlsDirectory_{};
    std::vector<std::uint8_t> executableBytes_;
    std::unique_ptr<cpu::Stack32> primaryStack_;
    std::string error_;
    bool loadAttempted_{false};
    bool importsBound_{false};
    std::size_t boundImportCount_{0U};
    std::vector<std::uint32_t> importedModuleHandles_;
    bool dependenciesLoadedAndBound_{false};
    bool dependencyReleaseCompleted_{false};
};

} // namespace wincompat::runtime
