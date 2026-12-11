#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>

namespace wincompat::runtime {

inline constexpr std::uint32_t kWin32ErrorInvalidParameter = 87U;
inline constexpr std::size_t kCoreWin32ApiCount = 10U;

// Process-wide clock and error state exposed to registered Win32 APIs. Keep
// this object alive for as long as the dispatcher may invoke its handlers.
class Win32ApiEnvironment {
public:
    explicit Win32ApiEnvironment(std::uint32_t processId = 1U,
                                 std::uint32_t threadId = 1U) noexcept;

    [[nodiscard]] std::uint32_t lastError() const noexcept;
    void setLastError(std::uint32_t value) noexcept;
    [[nodiscard]] std::uint32_t processId() const noexcept;
    [[nodiscard]] std::uint32_t threadId() const noexcept;
    void setThreadId(std::uint32_t value) noexcept;
    [[nodiscard]] bool registerThreadContext(std::uint32_t threadId) noexcept;
    void releaseThreadContext(std::uint32_t threadId) noexcept;
    [[nodiscard]] std::uint32_t lastErrorForThread(
        std::uint32_t threadId) const noexcept;
    void setLastErrorChangedCallback(
        std::function<void(std::uint32_t, std::uint32_t)> callback);
    [[nodiscard]] std::uint64_t elapsedMilliseconds() const noexcept;
    [[nodiscard]] std::uint64_t queryPerformanceTicks() const noexcept;
    [[nodiscard]] static std::uint64_t systemTimeAsFileTime() noexcept;

private:
    std::uint32_t lastError_{0U};
    std::uint32_t processId_{1U};
    std::uint32_t threadId_{1U};
    std::unordered_map<std::uint32_t, std::uint32_t> threadLastErrors_;
    std::function<void(std::uint32_t, std::uint32_t)> lastErrorChangedCallback_;
    std::chrono::steady_clock::time_point startTime_;
};

struct Win32ApiInstallResult {
    bool success{false};
    std::string error;
    std::size_t apiCount{0U};
    std::uint32_t thunkBase{0U};
};

// Installs the first portable Win32 API set. Each API receives a guest
// executable trap slot; imported names are registered for kernel32.dll and
// kernelbase.dll. The thunk range must be free and 16-byte aligned.
[[nodiscard]] Win32ApiInstallResult registerCoreWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    std::uint32_t thunkBase);

// Registers the non-returning x86 RtlUnwind thunk. The supplied handler owns
// thread/TEB selection and must set a validated EIP/ESP before returning true.
// The export is exposed through kernel32, kernelbase, and ntdll import names.
[[nodiscard]] Win32ApiInstallResult registerRtlUnwindWin32Api(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    GuestApiHandler handler,
    std::uint32_t thunkBase);

} // namespace wincompat::runtime
