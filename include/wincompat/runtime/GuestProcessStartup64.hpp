#pragma once

#include "wincompat/runtime/GuestProcessBootstrap64.hpp"
#include "wincompat/runtime/GuestDllMainRunner64.hpp"
#include "wincompat/runtime/GuestTlsCallbackRunner64.hpp"
#include "wincompat/runtime/GuestTlsStorage64.hpp"
#include "wincompat/pe/PEImage.hpp"

#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wincompat::runtime {

enum class GuestProcessStartupState64 {
    uninitialized,
    initializing,
    ready,
    failed
};

struct GuestProcessStartupResult64 {
    bool success{false};
    std::size_t dllsInitialized{0U};
    std::size_t callbacksExecuted{0U};
    std::uint64_t tebBase{0U};
    std::uint64_t tlsVectorBase{0U};
    std::uint64_t tlsVectorSize{0U};
    std::vector<std::uint64_t> tlsBlockBases;
    std::vector<std::uint64_t> tlsBlockSizes;
    cpu::CpuState64 initialState;
    std::string failedModule;
    std::string error;
};

// Runs DLL process attach in dependency-first order, then primary EXE TLS
// callbacks. The EXE is included in the same static TLS index/vector layout
// but never receives DllMain. On success initialState is ready for EXE entry.
// Releases only TLS mappings owned by a successful process-startup result.
// Safe to call again after a complete release; failed unmaps remain recorded
// so the caller can retry cleanup without losing ownership information.
[[nodiscard]] bool releaseGuestProcessTls64(
    cpu::Memory64& memory, GuestProcessStartupResult64& startup);

class GuestProcessStartup64 {
public:
    [[nodiscard]] GuestProcessStartupResult64 initialize(
        cpu::Memory64& memory,
        const GuestProcessBootstrapResult64& bootstrap,
        std::span<const GuestLoadedModuleInfo64> dependencyFirstDlls,
        const GuestLoadedModuleInfo64& executable,
        std::uint64_t tlsMinimumAddress,
        std::uint64_t tlsMaximumAddressExclusive,
        std::span<const GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t invocationStackBase,
        std::uint64_t invocationStackSize,
        std::uint64_t invocationExitAddress,
        std::uint64_t instructionLimit = 100000U);

    // End-to-end overload: derives the primary EXE TLS metadata, DLL order,
    // and executable regions from the mapped bootstrap and module manager.
    [[nodiscard]] GuestProcessStartupResult64 initializeFromImage(
        cpu::Memory64& memory,
        const GuestProcessBootstrapResult64& bootstrap,
        std::span<const std::uint8_t> executableFile,
        std::string_view executablePath,
        GuestModuleManager64& moduleManager,
        std::uint64_t tlsMinimumAddress,
        std::uint64_t tlsMaximumAddressExclusive,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t invocationStackBase,
        std::uint64_t invocationStackSize,
        std::uint64_t invocationExitAddress,
        std::uint64_t instructionLimit = 100000U);

    [[nodiscard]] GuestProcessStartupState64 state() const;

private:
    mutable std::mutex mutex_;
    GuestProcessStartupState64 state_{GuestProcessStartupState64::uninitialized};
};

} // namespace wincompat::runtime
