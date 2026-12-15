#pragma once

#include "wincompat/runtime/GuestProcessStartup64.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <string>

namespace wincompat::runtime {

enum class GuestProcessTeardownState64 {
    uninitialized,
    detaching,
    released,
    failed
};

struct GuestProcessTeardownResult64 {
    bool success{false};
    std::size_t callbacksExecuted{0U};
    std::size_t dllsDetached{0U};
    std::string failedModule;
    std::string error;
};

// Sends process-detach notifications before releasing the process TLS storage.
// The EXE's TLS callbacks run first, followed by DLLs in reverse dependency
// initialization order. A failure is latched; do not retry guest notifications.
class GuestProcessTeardown64 {
public:
    [[nodiscard]] GuestProcessTeardownResult64 teardown(
        cpu::Memory64& memory,
        GuestProcessStartupResult64& startup,
        std::span<const GuestLoadedModuleInfo64> dependencyFirstDlls,
        const GuestLoadedModuleInfo64& executable,
        std::span<const GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t invocationStackBase,
        std::uint64_t invocationStackSize,
        std::uint64_t invocationExitAddress,
        bool processTerminating = true,
        std::uint64_t instructionLimit = 100000U);

    [[nodiscard]] GuestProcessTeardownState64 state() const;

private:
    mutable std::mutex mutex_;
    GuestProcessTeardownState64 state_{GuestProcessTeardownState64::uninitialized};
};

} // namespace wincompat::runtime
