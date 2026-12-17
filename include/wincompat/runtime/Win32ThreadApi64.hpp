#pragma once

#include "wincompat/runtime/GuestThreadScheduler64.hpp"
#include "wincompat/runtime/Win32Api64.hpp"

#include <functional>

namespace wincompat::runtime {

class VirtualFileSystem;

inline constexpr std::size_t kThreadWin32Api64Count = 5U;

using GuestThreadSchedulerProvider64 =
    std::function<GuestThreadScheduler64*()>;

[[nodiscard]] Win32ApiInstallResult64 registerThreadWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestThreadScheduler64& scheduler,
    std::uint64_t thunkBase,
    std::size_t failAfterRegistrationForTesting = static_cast<std::size_t>(-1),
    VirtualFileSystem* fileSystem = nullptr);

// Registers the same API surface before the process scheduler exists. The
// provider is queried when a guest actually invokes a thread API.
[[nodiscard]] Win32ApiInstallResult64 registerThreadWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestThreadSchedulerProvider64 schedulerProvider,
    std::uint64_t thunkBase,
    std::size_t failAfterRegistrationForTesting = static_cast<std::size_t>(-1),
    VirtualFileSystem* fileSystem = nullptr);

} // namespace wincompat::runtime
