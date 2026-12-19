#pragma once

#include "wincompat/runtime/GuestApiDispatcher64.hpp"
#include "wincompat/runtime/GuestModuleManager64.hpp"

#include <cstdint>
#include <string>
#include <span>

namespace wincompat::runtime {

struct GuestFunctionExecutionResult64 {
    bool success{false};
    std::uint64_t instructionsExecuted{0U};
    std::string error;
};

// Executes a no-argument guest function using an isolated temporary stack.
[[nodiscard]] GuestFunctionExecutionResult64 executeGuestFunction64(
    cpu::Memory64& memory, std::uint64_t entryPoint, std::uint64_t tebBase,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t stackBase, std::uint64_t stackSize,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit = 100000U);

struct GuestDllMainExecutionResult64 {
    bool success{false};
    bool invoked{false};
    std::string failedModule;
    std::string error;
};

// Executes one DLL notification entry point through the bounded x64 executor.
// A zero entry point is a successful no-op; FALSE (RAX == 0) is treated as
// failure only for DLL_PROCESS_ATTACH. Other notification return values are
// ignored, matching the loader's process-detach behavior.
[[nodiscard]] GuestDllMainExecutionResult64 executeGuestDllMain64(
    cpu::Memory64& memory, std::uint64_t tebBase,
    const GuestLoadedModuleInfo64& module,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t stackBase, std::uint64_t stackSize,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit = 100000U,
    std::uint32_t reason = 1U,
    std::uint64_t reserved = 0U);

} // namespace wincompat::runtime
