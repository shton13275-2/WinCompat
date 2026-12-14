#pragma once

#include "wincompat/runtime/GuestThreadScheduler64.hpp"
#include "wincompat/runtime/Win32Api64.hpp"

namespace wincompat::runtime {

inline constexpr std::size_t kThreadWin32Api64Count = 5U;

[[nodiscard]] Win32ApiInstallResult64 registerThreadWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestThreadScheduler64& scheduler,
    std::uint64_t thunkBase);

} // namespace wincompat::runtime
