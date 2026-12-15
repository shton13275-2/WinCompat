#pragma once
#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher64.hpp"
#include "wincompat/runtime/GuestModuleManager64.hpp"
#include "wincompat/runtime/Win32Api64.hpp"
namespace wincompat::runtime {
inline constexpr std::size_t kModuleWin32Api64Count = 3U;
[[nodiscard]] Win32ApiInstallResult64 registerModuleWin32Apis64(
    ApiRegistry&, GuestApiDispatcher64&, cpu::Memory64&,
    Win32ApiEnvironment64&, GuestModuleManager64&, std::uint64_t thunkBase);
}
