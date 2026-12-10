#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>
#include <unordered_map>

namespace wincompat::runtime {

inline constexpr std::size_t kProcessWin32ApiCount = 6U;
inline constexpr std::uint32_t kCurrentProcessPseudoHandle = 0xFFFFFFFFU;
inline constexpr std::uint32_t kProcessStillActive = 259U;
inline constexpr std::uint32_t kProcessAccessTerminate = 0x00000001U;
inline constexpr std::uint32_t kProcessAccessQueryInformation = 0x00000400U;
inline constexpr std::uint32_t kProcessAccessQueryLimitedInformation = 0x00001000U;
inline constexpr std::uint32_t kProcessAccessSynchronize = 0x00100000U;
inline constexpr std::uint32_t kProcessErrorAccessDenied = 5U;
inline constexpr std::uint32_t kProcessErrorInvalidHandle = 6U;
inline constexpr std::uint32_t kProcessErrorInvalidParameter = 87U;

// Process-handle and lifetime state for the currently executing guest process.
// ExitProcess and TerminateProcess request immediate termination of the active
// bounded guest execution loop. Child-process creation is not implemented yet.
// OpenProcess currently resolves only this process ID.
class GuestProcessManager32 {
public:
    explicit GuestProcessManager32(std::uint32_t processId) noexcept;

    [[nodiscard]] std::uint32_t processId() const noexcept;
    [[nodiscard]] bool openProcess(
        std::uint32_t desiredAccess,
        bool inheritHandle,
        std::uint32_t processId,
        std::uint32_t& processHandle,
        std::uint32_t& error) noexcept;
    [[nodiscard]] bool getProcessId(
        std::uint32_t processHandle,
        std::uint32_t& processId,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] bool getExitCode(
        std::uint32_t processHandle,
        std::uint32_t& exitCode,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] bool terminateProcess(
        std::uint32_t processHandle,
        std::uint32_t exitCode,
        std::uint32_t& error) noexcept;
    [[nodiscard]] bool closeHandle(
        std::uint32_t processHandle,
        std::uint32_t& error) noexcept;
    [[nodiscard]] bool isProcessHandle(
        std::uint32_t processHandle) const noexcept;
    [[nodiscard]] bool terminationRequested() const noexcept;
    [[nodiscard]] std::uint32_t exitCode() const noexcept;
    [[nodiscard]] std::size_t openHandleCount() const noexcept;

private:
    struct ProcessHandle {
        std::uint32_t access{0U};
    };

    [[nodiscard]] bool hasAccess(
        std::uint32_t processHandle,
        std::uint32_t requiredAccess,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] std::uint32_t allocateHandle() noexcept;

    static constexpr std::uint32_t kFirstProcessHandle = 0xE0000000U;
    static constexpr std::uint32_t kAllowedAccess =
        kProcessAccessTerminate |
        kProcessAccessQueryInformation |
        kProcessAccessQueryLimitedInformation |
        kProcessAccessSynchronize;

    std::uint32_t processId_{1U};
    std::uint32_t exitCode_{kProcessStillActive};
    std::uint32_t nextHandle_{kFirstProcessHandle};
    bool terminationRequested_{false};
    std::unordered_map<std::uint32_t, ProcessHandle> handles_;
};

[[nodiscard]] Win32ApiInstallResult registerProcessWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestProcessManager32& processManager,
    std::uint32_t thunkBase);

} // namespace wincompat::runtime
