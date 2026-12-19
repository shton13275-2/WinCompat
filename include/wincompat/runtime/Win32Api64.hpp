#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher64.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string_view>
#include <map>
#include <string>

namespace wincompat::runtime {

class GuestMemoryManager64;

inline constexpr std::uint32_t kWin32ErrorInvalidParameter64 = 87U;
inline constexpr std::uint32_t kWin32ErrorNoAccess64 = 998U;
inline constexpr std::uint64_t kGuestTeb64LastErrorValueOffset = 0x68U;
inline constexpr std::size_t kCoreWin32Api64Count = 12U;

class Win32ApiEnvironment64 {
public:
    explicit Win32ApiEnvironment64(std::uint32_t processId = 1U,
                                   std::uint32_t threadId = 1U) noexcept;

    [[nodiscard]] std::uint32_t lastError() const noexcept;
    void setLastError(std::uint32_t value) noexcept;
    [[nodiscard]] bool bindThreadLastErrorSlot(
        cpu::Memory64& memory, std::uint64_t guestAddress) noexcept;
    [[nodiscard]] bool bindThreadLastErrorSlot(
        std::uint32_t threadId, cpu::Memory64& memory,
        std::uint64_t guestAddress) noexcept;
    // Binds LastErrorValue using a TEB base, avoiding duplicated layout offsets.
    [[nodiscard]] bool bindThreadTebLastErrorSlot(
        cpu::Memory64& memory, std::uint64_t tebBase) noexcept;
    [[nodiscard]] bool bindThreadTebLastErrorSlot(
        std::uint32_t threadId, cpu::Memory64& memory,
        std::uint64_t tebBase) noexcept;
    [[nodiscard]] std::uint32_t processId() const noexcept;
    [[nodiscard]] std::uint32_t threadId() const noexcept;
    void setThreadId(std::uint32_t value) noexcept;
    [[nodiscard]] std::uint64_t elapsedMilliseconds() const noexcept;
    [[nodiscard]] std::uint64_t queryPerformanceTicks() const noexcept;
    [[nodiscard]] static std::uint64_t systemTimeAsFileTime() noexcept;
    void setStandardOutputHandler(std::function<void(std::string_view)> handler);
    [[nodiscard]] bool writeStandardOutput(std::string_view text) noexcept;

private:
    struct ThreadLastErrorSlot {
        cpu::Memory64* memory{nullptr};
        std::uint64_t guestAddress{0U};
        std::uint32_t fallbackValue{0U};
    };
    std::map<std::uint32_t, ThreadLastErrorSlot> threadLastErrorSlots_;
    std::uint32_t processId_{1U};
    std::uint32_t threadId_{1U};
    std::chrono::steady_clock::time_point startTime_;
    std::function<void(std::string_view)> standardOutputHandler_;
};

struct Win32ApiInstallResult64 {
    bool success{false};
    std::string error;
    std::size_t apiCount{0U};
    std::uint64_t thunkBase{0U};
};

// Installs a bounded initial x64 kernel32/kernelbase API surface.
// Thunks use UD2 as a fail-closed instruction and are dispatched by address.
[[nodiscard]] Win32ApiInstallResult64 registerCoreWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    std::uint64_t thunkBase,
    std::size_t failAfterRegistrationForTesting = static_cast<std::size_t>(-1),
    const GuestMemoryManager64* memoryManager = nullptr);

} // namespace wincompat::runtime
