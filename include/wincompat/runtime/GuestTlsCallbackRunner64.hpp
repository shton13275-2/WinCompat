#pragma once

#include "wincompat/runtime/GuestApiDispatcher64.hpp"
#include "wincompat/runtime/GuestTlsThread64.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace wincompat::runtime {

struct GuestTlsCallbackExecutionResult64 {
    bool success{false};
    std::size_t callbacksExecuted{0U};
    std::string failedModule;
    std::string error;
};

// Executes TLS callbacks in the supplied order with the requested loader
// notification reason. Each callback receives (DLL image base, reason, nullptr)
// using the Windows x64 ABI, a 32-byte shadow space, and a temporary bounded
// guest stack. GS is set to the guest TEB so callbacks can access the TLS vector.
[[nodiscard]] GuestTlsCallbackExecutionResult64 executeGuestTlsCallbacks64(
    cpu::Memory64& memory, std::uint64_t tebBase,
    std::span<const GuestTlsCallback64> callbacks,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t stackBase, std::uint64_t stackSize,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit = 100000U,
    std::uint32_t reason = 1U);

} // namespace wincompat::runtime
