#pragma once

#include "wincompat/runtime/GuestDllMainRunner64.hpp"
#include "wincompat/runtime/GuestTlsCallbackRunner64.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace wincompat::runtime {

enum class GuestDllInitializationState64 {
    uninitialized,
    initializing,
    initialized,
    failed
};

struct GuestDllInitializationResult64 {
    bool success{false};
    std::size_t modulesInitialized{0U};
    std::size_t callbacksExecuted{0U};
    std::vector<std::uint64_t> tlsBlockBases;
    std::uint64_t tlsVectorBase{0U};
    std::string failedModule;
    std::string error;
};

// One-shot process-attach coordinator. The caller supplies a dependency-first
// module snapshot and guest virtual addresses reserved for TLS and invocation
// stacks. All static TLS is prepared before any guest initialization code runs.
class GuestDllInitialization64 {
public:
    [[nodiscard]] GuestDllInitializationResult64 initializeProcessAttach(
        cpu::Memory64& memory,
        std::span<const GuestLoadedModuleInfo64> dependencyFirstModules,
        std::uint64_t tebBase, std::uint64_t tlsVectorBase,
        std::span<const std::uint64_t> tlsBlockBases,
        std::span<const GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t stackBase, std::uint64_t stackSize,
        std::uint64_t exitAddress,
        std::uint64_t instructionLimit = 100000U,
        bool tlsStoragePreReserved = false);

    // Convenience overload that reserves TLS blocks/vector from a bounded
    // guest address range before starting DLL process attach.
    [[nodiscard]] GuestDllInitializationResult64 initializeProcessAttach(
        cpu::Memory64& memory,
        std::span<const GuestLoadedModuleInfo64> dependencyFirstModules,
        std::uint64_t tebBase,
        std::span<const GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t stackBase, std::uint64_t stackSize,
        std::uint64_t exitAddress,
        std::uint64_t minimumTlsAddress = 0x0000000060000000ULL,
        std::uint64_t maximumTlsAddressExclusive = 0x0000800000000000ULL,
        std::uint64_t instructionLimit = 100000U);

    [[nodiscard]] GuestDllInitializationState64 state() const;

private:
    mutable std::mutex mutex_;
    GuestDllInitializationState64 state_{
        GuestDllInitializationState64::uninitialized};
};

} // namespace wincompat::runtime
