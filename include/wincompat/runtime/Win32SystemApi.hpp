#pragma once
#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"
#include "wincompat/runtime/Win32Api.hpp"
#include <cstddef>
#include <cstdint>
namespace wincompat::runtime {
inline constexpr std::size_t kSystemWin32ApiCount = 13U;
[[nodiscard]] Win32ApiInstallResult registerSystemWin32Apis(
    ApiRegistry& registry, GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory, Win32ApiEnvironment& environment,
    std::uint32_t thunkBase);
} // namespace wincompat::runtime
