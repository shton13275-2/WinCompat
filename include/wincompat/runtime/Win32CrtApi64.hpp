#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/runtime/Win32MemoryApi64.hpp"

#include <cstddef>
#include <cstdint>

namespace wincompat::runtime {

inline constexpr std::size_t kCrtWin32Api64Count = 13U;
inline constexpr std::uint64_t kCrtWin32Api64DataOffset = 0x1000U;
inline constexpr std::uint64_t kCrtWin32Api64DataBytes = 0x1000U;

[[nodiscard]] Win32ApiInstallResult64 registerCrtWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestMemoryManager64& memoryManager,
    std::uint64_t thunkBase);

} // namespace wincompat::runtime
