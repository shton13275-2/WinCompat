#pragma once

#include "wincompat/runtime/GuestProcessStartup64.hpp"

#include <cstdint>
#include <span>
#include <string>

namespace wincompat::runtime {

struct GuestProcessExecutionResult64 {
    bool success{false};
    std::uint64_t exitCode{0U};
    cpu::ExecutionResult64 execution;
    std::string error;
};

// Transfers the initialized CPU state into the bounded x64 executor.
// Completion occurs only when guest control flow reaches the process exit
// sentinel; API calls are routed through the supplied dispatcher.
[[nodiscard]] GuestProcessExecutionResult64 executeGuestProcess64(
    cpu::Memory64& memory,
    const GuestProcessStartupResult64& startup,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit = 1000000U);

} // namespace wincompat::runtime
