#pragma once

#include "wincompat/runtime/GuestThreadScheduler.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>

namespace wincompat::runtime {

class GuestSyncObjectManager;
class GuestProcessManager32;

inline constexpr std::size_t kThreadWin32ApiCount = 16U;
inline constexpr std::uint32_t kWaitObject0 = 0x00000000U;
inline constexpr std::uint32_t kWaitAbandoned0 = 0x00000080U;
inline constexpr std::uint32_t kWaitTimeout = 0x00000102U;
inline constexpr std::uint32_t kWaitFailed = 0xFFFFFFFFU;
inline constexpr std::uint32_t kWaitIoCompletion = 0x000000C0U;
inline constexpr std::uint32_t kWaitMaximumObjects = 64U;
inline constexpr std::uint32_t kErrorNotSupported = 50U;
inline constexpr std::uint32_t kThreadErrorNoAccess = 998U;
inline constexpr std::uint32_t kThreadErrorNoMoreItems = 259U;

// Adds the thread-control APIs. CloseHandle remains the shared handle API
// registered by registerFileWin32Apis; pass the same scheduler there so it
// can close both file and thread handles.
[[nodiscard]] Win32ApiInstallResult registerThreadWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestThreadScheduler32& scheduler,
    std::uint32_t thunkBase,
    GuestSyncObjectManager* syncObjects = nullptr,
    GuestProcessManager32* processManager = nullptr);

} // namespace wincompat::runtime
