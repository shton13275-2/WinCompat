#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace wincompat::runtime {

inline constexpr std::size_t kEnvironmentWin32ApiCount = 8U;

// Separate scratch mapping for the static command line returned by
// GetCommandLineA. Keeping it separate prevents RX thunk protection from
// accidentally making the command-line buffer read-only.
inline constexpr std::uint32_t kCommandLineScratchBytes = 4096U;
inline constexpr std::uint32_t kCommandLineScratchOffset = 0x10000U;
inline constexpr std::uint32_t kMaximumCommandLineBytes = 0x1FFU;

inline constexpr std::uint32_t kEnvironmentErrorFileNotFound = 2U;
inline constexpr std::uint32_t kEnvironmentErrorInvalidParameter = 87U;
inline constexpr std::uint32_t kEnvironmentErrorInsufficientBuffer = 122U;
inline constexpr std::uint32_t kEnvironmentErrorEnvironmentNotFound = 203U;
inline constexpr std::uint32_t kEnvironmentErrorFilenameExceededRange = 206U;

// Process-wide environment, command line, and working directory. Variable names
// are stored upper-cased because the Win32 environment block is case
// insensitive; values keep their original bytes.
struct Win32EnvironmentStore {
    std::map<std::string, std::string> variables;
    std::map<std::string, std::vector<std::uint16_t>> wideVariables;
    std::string commandLine = "\"C:\\WinCompat\\App.exe\"";
    std::string currentDirectory = "C:\\";

    // Fills in the usual variables an application's CRT expects at startup.
    void applyDefaults();

    // Case-insensitive lookup; returns nullptr when the name is absent.
    [[nodiscard]] const std::string* find(const std::string& name) const;

    void set(const std::string& name, const std::string& value);
    void setWide(const std::string& name, const std::vector<std::uint16_t>& value);
    [[nodiscard]] const std::vector<std::uint16_t>* findWide(const std::string& name) const;
    bool erase(const std::string& name);
};

// Installs GetCommandLineA, Get/SetEnvironmentVariableA/W, Get/SetCurrentDirectoryA,
// and ExpandEnvironmentStringsA. Thunks and command-line scratch are placed
// in separate mappings: a 16-byte-aligned thunk range and a RW scratch page at
// thunkBase + kCommandLineScratchOffset.
[[nodiscard]] Win32ApiInstallResult registerEnvironmentWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    Win32EnvironmentStore& store,
    std::uint32_t thunkBase);

} // namespace wincompat::runtime
