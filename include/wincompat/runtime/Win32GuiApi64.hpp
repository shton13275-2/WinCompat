#pragma once

#include "wincompat/platform/GuiBridge.hpp"
#include "wincompat/runtime/Win32Api64.hpp"

#include <vector>

namespace wincompat::runtime {

inline constexpr std::size_t kUser32GuiWin32Api64Count = 22U;
inline constexpr std::size_t kGdi32GuiWin32Api64Count = 5U;
inline constexpr std::size_t kCursorGuiWin32Api64Count = 2U;
inline constexpr std::size_t kAdditionalUser32GuiWin32Api64Count = 12U;
inline constexpr std::size_t kComctl32GuiWin32Api64Count = 7U;
inline constexpr std::size_t kGuiWin32Api64Count =
    kUser32GuiWin32Api64Count + kGdi32GuiWin32Api64Count +
    kCursorGuiWin32Api64Count + kAdditionalUser32GuiWin32Api64Count +
    kComctl32GuiWin32Api64Count;

struct Win32GuiExecutionContext64 {
    const std::vector<GuestCodeRegion64>* codeRegions{nullptr};
    const std::uint64_t* exitAddress{nullptr};
};

[[nodiscard]] Win32ApiInstallResult64 registerGuiWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    platform::GuiBridge& bridge,
    std::uint64_t thunkBase,
    Win32GuiExecutionContext64* executionContext = nullptr);

} // namespace wincompat::runtime
