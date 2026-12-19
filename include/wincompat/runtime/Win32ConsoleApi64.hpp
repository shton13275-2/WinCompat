#pragma once

#include "wincompat/runtime/Win32Api64.hpp"

namespace wincompat::runtime {

inline constexpr std::size_t kConsoleWin32Api64Count = 5U;

[[nodiscard]] Win32ApiInstallResult64 registerConsoleWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    std::uint64_t thunkBase);

} // namespace wincompat::runtime
