#pragma once

#include "wincompat/runtime/GuestProcessStartup64.hpp"

#include <cstdint>
#include <mutex>
#include <span>
#include <string>

namespace wincompat::runtime {

enum class GuestThreadTlsState64 {
    uninitialized,
    attaching,
    attached,
    detaching,
    detached,
    failed
};

struct GuestThreadTlsResult64 {
    bool success{false};
    std::size_t callbacksExecuted{0U};
    std::size_t dllsNotified{0U};
    std::string failedModule;
    std::string error;
};

// Owns one guest thread's static TLS vector and blocks. The supplied layouts
// must use the same process-wide module order as process startup (EXE first,
// then DLLs in dependency-first order).
class GuestThreadTls64 {
public:
    [[nodiscard]] GuestThreadTlsResult64 attach(
        cpu::Memory64& memory,
        std::uint64_t tebBase,
        std::span<const GuestTlsModuleLayout64> processModuleLayout,
        std::span<const GuestLoadedModuleInfo64> dependencyFirstDlls,
        const GuestLoadedModuleInfo64& executable,
        std::span<const GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t invocationStackBase,
        std::uint64_t invocationStackSize,
        std::uint64_t invocationExitAddress,
        std::uint64_t tlsMinimumAddress,
        std::uint64_t tlsMaximumAddressExclusive,
        std::uint64_t instructionLimit = 100000U);

    [[nodiscard]] GuestThreadTlsResult64 detach(
        cpu::Memory64& memory,
        std::span<const GuestLoadedModuleInfo64> dependencyFirstDlls,
        const GuestLoadedModuleInfo64& executable,
        std::span<const GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t invocationStackBase,
        std::uint64_t invocationStackSize,
        std::uint64_t invocationExitAddress,
        std::uint64_t instructionLimit = 100000U);

    // Releases retained mappings after a detach notification failure when the
    // host elects forced cleanup rather than retrying guest callbacks.
    [[nodiscard]] bool releaseAfterFailure(cpu::Memory64& memory);

    [[nodiscard]] GuestThreadTlsState64 state() const;
    [[nodiscard]] std::uint64_t vectorBase() const;

private:
    mutable std::mutex mutex_;
    GuestThreadTlsState64 state_{GuestThreadTlsState64::uninitialized};
    GuestProcessStartupResult64 storage_{};
};

} // namespace wincompat::runtime
