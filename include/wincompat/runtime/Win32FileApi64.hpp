#pragma once

#include "wincompat/runtime/Win32Api64.hpp"

#include <cstddef>
#include <cstdint>

namespace wincompat::runtime {

class VirtualFileSystem;

inline constexpr std::size_t kFileWin32Api64Count = 35U;

[[nodiscard]] Win32ApiInstallResult64 registerFileWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    VirtualFileSystem& fileSystem,
    std::uint64_t thunkBase);

} // namespace wincompat::runtime
