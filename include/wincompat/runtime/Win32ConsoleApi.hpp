#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace wincompat::runtime {

inline constexpr std::size_t kConsoleWin32ApiCount = 8U;

// The pseudo handles a 32-bit console guest observes: (DWORD)-10, -11, -12.
inline constexpr std::uint32_t kStdInputHandle = 0xFFFFFFF6U;
inline constexpr std::uint32_t kStdOutputHandle = 0xFFFFFFF5U;
inline constexpr std::uint32_t kStdErrorHandle = 0xFFFFFFF4U;

// GetLastError codes this module produces.
inline constexpr std::uint32_t kConsoleErrorInvalidFunction = 1U;
inline constexpr std::uint32_t kConsoleErrorInvalidHandle = 6U;
inline constexpr std::uint32_t kConsoleErrorInvalidParameter = 87U;

// ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT
inline constexpr std::uint32_t kConsoleModeDefault = 0x0003U;
inline constexpr std::uint32_t kConsoleModeAll = 0x00F7U;

// Backing store for the pseudo console. Everything is kept as UTF-8 so the host
// layer can present it directly, whether the guest called the A or the W entry
// point. The buffer is bounded; the oldest bytes are dropped on overflow.
struct GuestConsole {
    std::vector<std::uint8_t> standardOutput;
    std::vector<std::uint8_t> standardError;
    std::size_t maximumBytes = 4U * 1024U * 1024U;
    std::uint32_t outputMode = kConsoleModeDefault;
    std::uint32_t inputMode = 0U;
    std::uint32_t redirectOutput = kStdOutputHandle;
    std::uint32_t redirectError = kStdErrorHandle;
    bool allocated = false;

    // Appends to the stream behind handle and returns how many bytes were
    // accepted. An unknown handle appends nothing and returns 0.
    std::size_t append(std::uint32_t handle, const std::vector<std::uint8_t>& bytes);

    // Drops everything, e.g. on process teardown or FreeConsole.
    void clear();

    // Guest handle for a standard stream after SetStdHandle redirection.
    [[nodiscard]] std::uint32_t handleFor(std::uint32_t standardStream) const;
};

// Installs GetStdHandle, SetStdHandle, GetConsoleMode, SetConsoleMode,
// AllocConsole, FreeConsole, WriteConsoleA, and WriteConsoleW into kernel32.dll
// and kernelbase.dll. The thunk range must be free, 16-byte aligned, and
// kConsoleWin32ApiCount * 16 bytes long inside the guest address space.
[[nodiscard]] Win32ApiInstallResult registerConsoleWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestConsole& console,
    std::uint32_t thunkBase);

} // namespace wincompat::runtime
