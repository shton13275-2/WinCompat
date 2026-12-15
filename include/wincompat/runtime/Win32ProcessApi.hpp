#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>

namespace wincompat::runtime {

inline constexpr std::size_t kProcessWin32ApiCount = 8U;
inline constexpr std::uint32_t kCurrentProcessPseudoHandle = 0xFFFFFFFFU;
inline constexpr std::uint32_t kProcessStillActive = 259U;
inline constexpr std::uint32_t kProcessAccessTerminate = 0x00000001U;
inline constexpr std::uint32_t kProcessAccessQueryInformation = 0x00000400U;
inline constexpr std::uint32_t kProcessAccessQueryLimitedInformation = 0x00001000U;
inline constexpr std::uint32_t kProcessAccessSynchronize = 0x00100000U;
inline constexpr std::uint32_t kProcessErrorAccessDenied = 5U;
inline constexpr std::uint32_t kProcessErrorInvalidHandle = 6U;
inline constexpr std::uint32_t kProcessErrorInvalidParameter = 87U;
inline constexpr std::uint32_t kProcessErrorNoAccess = 998U;
inline constexpr std::uint32_t kProcessErrorNotSupported = 50U;
inline constexpr std::uint32_t kProcessErrorNoUnicodeTranslation = 1113U;

struct GuestChildProcessRequest32 {
    bool wide{false};
    std::string applicationName;
    std::string commandLine;
    std::string currentDirectory;
    std::uint32_t processAttributesAddress{0U};
    std::uint32_t threadAttributesAddress{0U};
    std::uint32_t inheritHandles{0U};
    std::uint32_t creationFlags{0U};
    std::uint32_t environmentAddress{0U};
    std::uint32_t startupInfoAddress{0U};
    std::uint32_t processInformationAddress{0U};
};

struct GuestChildProcessOperations32 {
    std::uint32_t processId{0U};
    std::uint32_t threadId{0U};
    // A zero timeout must poll without blocking; nonzero timeouts implement
    // the corresponding process or primary-thread wait.
    std::function<bool(bool, std::uint32_t, bool&, std::uint32_t&)> wait;
    std::function<bool(std::uint32_t, std::uint32_t&)> terminate;
    std::function<bool(std::uint32_t&, std::uint32_t&)> processExitCode;
    std::function<bool(std::uint32_t&, std::uint32_t&)> threadExitCode;
};

using GuestChildProcessLauncher32 = std::function<bool(
    const GuestChildProcessRequest32&, cpu::Memory32&,
    GuestChildProcessOperations32&, std::uint32_t&)>;

// Process-handle and lifetime state for the currently executing guest process.
// ExitProcess and TerminateProcess request immediate termination of the active
// bounded guest execution loop. The child launcher creates an independent
// address space/runtime and returns operations for its process and primary
// thread; this manager owns the guest handles and PROCESS_INFORMATION output.
// OpenProcess resolves this process ID and child processes launched by the
// configured host callback.
class GuestProcessManager32 {
public:
    explicit GuestProcessManager32(std::uint32_t processId) noexcept;

    void setChildProcessLauncher(GuestChildProcessLauncher32 launcher);
    [[nodiscard]] bool launchChild(
        const GuestChildProcessRequest32& request,
        cpu::Memory32& parentMemory, std::uint32_t& error) noexcept;
    [[nodiscard]] bool isChildHandle(
        std::uint32_t handle, bool& threadHandle) const noexcept;
    [[nodiscard]] bool waitForChild(
        std::uint32_t handle, std::uint32_t timeout,
        bool& signaled, std::uint32_t& error) const noexcept;
    [[nodiscard]] bool getChildExitCode(
        std::uint32_t handle, std::uint32_t& exitCode,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] bool getChildThreadId(
        std::uint32_t handle, std::uint32_t& threadId,
        std::uint32_t& error) const noexcept;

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
    struct ChildProcessState {
        GuestChildProcessOperations32 operations;
    };
    struct ProcessHandle {
        std::uint32_t access{0U};
        std::uint32_t processId{0U};
        std::shared_ptr<ChildProcessState> childProcess;
    };
    struct ChildHandle {
        std::shared_ptr<ChildProcessState> process;
        bool threadHandle{false};
    };

    [[nodiscard]] bool hasAccess(
        std::uint32_t processHandle,
        std::uint32_t requiredAccess,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] std::uint32_t allocateHandle() noexcept;
    void reapCompletedChildProcesses() noexcept;

    static constexpr std::uint32_t kFirstProcessHandle = 0xE0000000U;
    static constexpr std::uint32_t kLastProcessHandle = 0xEFFFFFFFU;
    static constexpr std::size_t kMaximumChildProcesses = 64U;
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
    std::unordered_map<std::uint32_t, ChildHandle> childHandles_;
    std::unordered_map<std::uint32_t, std::shared_ptr<ChildProcessState>>
        childProcessesById_;
    GuestChildProcessLauncher32 childProcessLauncher_;
};

[[nodiscard]] Win32ApiInstallResult registerProcessWin32Apis(
    ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory,
    Win32ApiEnvironment& environment,
    GuestProcessManager32& processManager,
    std::uint32_t thunkBase);

} // namespace wincompat::runtime
