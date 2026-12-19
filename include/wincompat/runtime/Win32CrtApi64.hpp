#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/runtime/Win32MemoryApi64.hpp"
#include "wincompat/runtime/GuestApiDispatcher64.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace wincompat::runtime {

inline constexpr std::size_t kCrtWin32Api64Count = 15U;
inline constexpr std::uint64_t kCrtWin32Api64DataOffset = 0x1000U;
inline constexpr std::uint64_t kCrtWin32Api64DataBytes = 0x1000U;
struct GuestCrtExecutionContext64 {
    const std::vector<GuestCodeRegion64>* codeRegions{nullptr};
    std::uint64_t tebBase{0U};
    std::uint64_t stackBase{0U};
    std::uint64_t stackSize{0U};
    std::uint64_t exitAddress{0U};
    std::uint64_t instructionLimit{100000U};
    std::string executablePath;
    std::vector<std::string> commandLineArguments;
};


[[nodiscard]] Win32ApiInstallResult64 registerCrtWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestMemoryManager64& memoryManager,
    std::uint64_t thunkBase,
    GuestCrtExecutionContext64* executionContext = nullptr);

} // namespace wincompat::runtime
