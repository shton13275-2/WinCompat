#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>

namespace wincompat::runtime {

inline constexpr std::size_t kStringWin32ApiCount = 4U;

// MultiByteToWideChar dwFlags.
inline constexpr std::uint32_t kMbErrInvalidChars = 0x00000001U;
// WideCharToMultiByte dwFlags.
inline constexpr std::uint32_t kWcErrInvalidChars = 0x00000080U;

// GetLastError codes this module produces.
inline constexpr std::uint32_t kStringErrorInvalidParameter = 87U;
inline constexpr std::uint32_t kStringErrorInvalidFlags = 1004U;
inline constexpr std::uint32_t kStringErrorInsufficientBuffer = 122U;
inline constexpr std::uint32_t kStringErrorNoUnicodeTranslation = 1113U;

// Installs MultiByteToWideChar, WideCharToMultiByte, lstrlenA, and lstrlenW
// into kernel32.dll and kernelbase.dll. Code pages 0/1252, 1/437, and 65001 are
// modelled; anything else reports ERROR_INVALID_PARAMETER, and unrepresentable
// wide characters narrow to '?' exactly like lpDefaultChar = nullptr.
//
// The thunk range must be free, 16-byte aligned, and kStringWin32ApiCount * 16
// bytes long inside the guest address space.
[[nodiscard]] Win32ApiInstallResult registerStringWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    std::uint32_t thunkBase);

} // namespace wincompat::runtime
