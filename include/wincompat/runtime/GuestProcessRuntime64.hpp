#pragma once

#include "wincompat/platform/GuiBridge.hpp"
#include "wincompat/runtime/GuestModuleManager64.hpp"
#include "wincompat/runtime/GuestProcessLifecycle64.hpp"
#include "wincompat/runtime/GuestProcessStartup64.hpp"
#include "wincompat/runtime/Win32FileApi64.hpp"
#include "wincompat/runtime/Win32ThreadApi64.hpp"
#include "wincompat/runtime/Win32ModuleApi64.hpp"
#include "wincompat/runtime/Win32GuiApi64.hpp"
#include "wincompat/runtime/Win32MemoryApi64.hpp"
#include "wincompat/runtime/Win32CrtApi64.hpp"
#include "wincompat/runtime/Win32ConsoleApi64.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wincompat::runtime {

inline constexpr std::uint64_t kGuestProcessRuntime64CoreThunkBase =
    0x0000000050000000ULL;
inline constexpr std::uint64_t kGuestProcessRuntime64ModuleThunkBase =
    0x0000000050000800ULL;
inline constexpr std::uint64_t kGuestProcessRuntime64ThreadThunkBase =
    0x0000000050001000ULL;
inline constexpr std::uint64_t kGuestProcessRuntime64GuiThunkBase =
    0x0000000050001800ULL;
inline constexpr std::uint64_t kGuestProcessRuntime64MemoryThunkBase =
    0x0000000050002000ULL;
inline constexpr std::uint64_t kGuestProcessRuntime64FileThunkBase =
    0x0000000050002800ULL;
inline constexpr std::uint64_t kGuestProcessRuntime64CrtThunkBase =
    0x0000000050003000ULL;
inline constexpr std::uint64_t kGuestProcessRuntime64ConsoleThunkBase =
    0x0000000050003800ULL;

enum class GuestProcessRuntimeState64 {
    uninitialized,
    initialized,
    running,
    completed,
    shuttingDown,
    released,
    failed
};

struct GuestProcessRuntimeOptions64 {
    std::uint32_t processId{1U};
    std::uint32_t primaryThreadId{1U};
    std::uint64_t coreThunkBase{kGuestProcessRuntime64CoreThunkBase};
    std::uint64_t moduleThunkBase{kGuestProcessRuntime64ModuleThunkBase};
    std::uint64_t threadThunkBase{kGuestProcessRuntime64ThreadThunkBase};
    std::uint64_t guiThunkBase{kGuestProcessRuntime64GuiThunkBase};
    std::uint64_t memoryThunkBase{kGuestProcessRuntime64MemoryThunkBase};
    std::uint64_t fileThunkBase{kGuestProcessRuntime64FileThunkBase};
    std::uint64_t crtThunkBase{kGuestProcessRuntime64CrtThunkBase};
    std::uint64_t consoleThunkBase{kGuestProcessRuntime64ConsoleThunkBase};
    GuestProcessBootstrapOptions64 bootstrap{};
    std::uint64_t workerStackSize{64U * 1024U};
    std::uint64_t firstWorkerStackBase{0x0000000074000000ULL};
    std::uint64_t tlsMinimumAddress{0x0000000060000000ULL};
    std::uint64_t tlsMaximumAddressExclusive{0x0000800000000000ULL};
    std::uint64_t tebMinimumAddress{0x0000000076000000ULL};
    std::uint64_t tebMaximumAddressExclusive{0x000000007F000000ULL};
    std::uint64_t guestInitializationInstructionLimit{100000U};
};

struct GuestProcessRuntimeLoadResult64 {
    bool success{false};
    std::string error;
    GuestProcessBootstrapResult64 bootstrap;
};

// Owns the x64 API, module, startup, scheduler, and execution state for one
// guest process. Guest memory and the VFS remain host-owned and must outlive
// this runtime. The runtime is staged: initialize APIs, load/start the image,
// run bounded quanta, then explicitly shut down.
class GuestProcessRuntime64 {
public:
    GuestProcessRuntime64(
        cpu::Memory64& memory,
        VirtualFileSystem& fileSystem,
        const GuestProcessRuntimeOptions64& options = {});
    ~GuestProcessRuntime64();

    GuestProcessRuntime64(const GuestProcessRuntime64&) = delete;
    GuestProcessRuntime64& operator=(const GuestProcessRuntime64&) = delete;
    GuestProcessRuntime64(GuestProcessRuntime64&&) = delete;
    GuestProcessRuntime64& operator=(GuestProcessRuntime64&&) = delete;

    [[nodiscard]] bool initialize();
    [[nodiscard]] GuestProcessRuntimeLoadResult64 loadProcess(
        std::span<const std::uint8_t> executableFile,
        std::string_view executablePath);
    [[nodiscard]] GuestProcessCoordinatorStep64 runNextQuantum(
        std::uint64_t instructionBudget = 1000U);
    [[nodiscard]] bool advanceVirtualTime(
        std::uint64_t elapsedMilliseconds) noexcept;
    [[nodiscard]] GuestProcessLifecycleResult64 shutdown(
        bool processTerminating = true);

    [[nodiscard]] GuestProcessRuntimeState64 state() const noexcept;
    [[nodiscard]] const std::string& error() const noexcept;
    [[nodiscard]] std::size_t registeredApiCount() const noexcept;
    [[nodiscard]] ApiRegistry& apiRegistry() noexcept;
    [[nodiscard]] GuestApiDispatcher64& dispatcher() noexcept;
    [[nodiscard]] Win32ApiEnvironment64& environment() noexcept;
    [[nodiscard]] const std::string& standardOutput() const noexcept;
    void clearStandardOutput() noexcept;
    [[nodiscard]] GuestModuleManager64& moduleManager() noexcept;
    [[nodiscard]] platform::GuiBridge& guiBridge() noexcept;
    [[nodiscard]] const GuestProcessBootstrapResult64& bootstrap() const noexcept;
    [[nodiscard]] const GuestProcessStartupResult64& startup() const noexcept;

private:
    bool fail(std::string message);
    [[nodiscard]] bool releaseApiSurface(std::string& error);

    GuestProcessRuntimeOptions64 options_;
    cpu::Memory64* memory_{nullptr};
    VirtualFileSystem* fileSystem_{nullptr};
    ApiRegistry registry_;
    GuestApiDispatcher64 dispatcher_;
    Win32ApiEnvironment64 environment_;
    GuestModuleManager64 moduleManager_;
    GuestMemoryManager64 memoryManager_;
    platform::GuiBridge guiBridge_;
    Win32GuiExecutionContext64 guiExecutionContext_{};
    GuestProcessStartup64 processStartup_;
    GuestProcessTeardown64 processTeardown_;
    GuestProcessLifecycle64 lifecycle_;
    GuestProcessBootstrapResult64 bootstrap_;
    GuestProcessStartupResult64 startup_;
    GuestLoadedModuleInfo64 executable_;
    std::vector<GuestLoadedModuleInfo64> dependencyFirstDlls_;
    std::vector<GuestCodeRegion64> codeRegions_;
    std::vector<GuestTlsModuleLayout64> moduleTlsLayout_;

    // Declaration order ensures the scheduler is destroyed before its TLS
    // adapter, and the coordinator is destroyed before either dependency.
    std::unique_ptr<GuestThreadTlsSchedulerAdapter64> threadTls_;
    std::unique_ptr<GuestThreadScheduler64> scheduler_;
    std::unique_ptr<GuestProcessExecutionSession64> execution_;
    std::unique_ptr<GuestProcessThreadCoordinator64> coordinator_;

    std::string error_;
    std::string standardOutput_;
    std::size_t registeredApiCount_{0U};
    bool coreThunksMapped_{false};
    bool moduleThunksMapped_{false};
    bool threadThunksMapped_{false};
    bool guiThunksMapped_{false};
    bool memoryThunksMapped_{false};
    bool fileThunksMapped_{false};
    bool crtThunksMapped_{false};
    bool consoleThunksMapped_{false};
    bool crtRegistryReleased_{false};
    bool user32RegistryReleased_{false};
    bool gdi32RegistryReleased_{false};
    bool comctl32RegistryReleased_{false};
    bool kernel32RegistryReleased_{false};
    bool kernelbaseRegistryReleased_{false};
    GuestProcessRuntimeState64 state_{GuestProcessRuntimeState64::uninitialized};
};

} // namespace wincompat::runtime
