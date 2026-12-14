#pragma once

#include "wincompat/runtime/GuestApiDispatcher64.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <string>
#include <vector>

namespace wincompat::runtime {

inline constexpr std::uint32_t kGuestThreadErrorInvalidHandle64 = 6U;
inline constexpr std::uint32_t kGuestThreadErrorInvalidParameter64 = 87U;
inline constexpr std::uint32_t kGuestThreadErrorNotEnoughMemory64 = 8U;
inline constexpr std::uint32_t kGuestThreadStillActive64 = 259U;

enum class GuestThreadState64 { ready, running, blocked, terminated, failed };

enum class GuestThreadWaitResult64 { blocked, alreadyCompleted, timedOut, invalidHandle, selfWait };

struct GuestThreadInfo64 {
    std::uint32_t threadId{0U};
    GuestThreadState64 state{GuestThreadState64::ready};
    std::uint32_t exitCode{kGuestThreadStillActive64};
    std::uint64_t instructionsExecuted{0U};
    std::string error;
};

struct GuestThreadStep64 {
    bool ranThread{false};
    std::uint32_t threadId{0U};
    std::uint64_t instructionsExecuted{0U};
    GuestThreadState64 state{GuestThreadState64::ready};
    std::string error;
};

// Deterministic cooperative x64 scheduler. Each worker has a private stack
// and complete architectural state. A quantum ends at the instruction budget
// or the process exit sentinel; no host thread or preemption is involved.
class GuestThreadScheduler64 {
public:
    GuestThreadScheduler64(
        cpu::Memory64& memory,
        const GuestApiDispatcher64& dispatcher,
        std::span<const GuestCodeRegion64> codeRegions,
        std::uint64_t exitAddress,
        std::uint32_t primaryThreadId = 1U,
        std::uint64_t defaultStackSize = 64U * 1024U,
        std::uint64_t firstStackBase = 0x0000000074000000ULL);

    ~GuestThreadScheduler64();
    GuestThreadScheduler64(const GuestThreadScheduler64&) = delete;
    GuestThreadScheduler64& operator=(const GuestThreadScheduler64&) = delete;

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] const std::string& initializationError() const noexcept;
    [[nodiscard]] bool createThread(
        std::uint64_t startAddress, std::uint64_t parameter,
        std::uint32_t& threadHandle, std::uint32_t& error,
        std::uint64_t stackSize = 0U);
    [[nodiscard]] GuestThreadStep64 runNextQuantum(
        std::uint64_t instructionBudget = 1000U);
    [[nodiscard]] bool getThreadInfo(
        std::uint32_t threadHandle, GuestThreadInfo64& info,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] bool closeThread(
        std::uint32_t threadHandle, std::uint32_t& error) noexcept;
    // Blocks the currently running worker (or a ready worker in scheduler tests)
    // until the target exits. Guest API dispatch performs the yield boundary.
    [[nodiscard]] GuestThreadWaitResult64 blockThreadOn(
        std::uint32_t waiterId, std::uint32_t targetId) noexcept;
    [[nodiscard]] GuestThreadWaitResult64 waitThreadOn(
        std::uint32_t waiterId, std::uint32_t targetId,
        std::uint32_t timeoutMilliseconds) noexcept;
    // Records a primary-thread wait without pretending the primary CPU context
    // is a scheduler worker. The process coordinator owns its actual suspension.
    [[nodiscard]] GuestThreadWaitResult64 blockPrimaryThreadOn(
        std::uint32_t targetId) noexcept;
    [[nodiscard]] GuestThreadWaitResult64 waitPrimaryThreadOn(
        std::uint32_t targetId, std::uint32_t timeoutMilliseconds) noexcept;
    [[nodiscard]] bool primaryThreadBlocked() const noexcept;
    void cancelPrimaryWait() noexcept;
    [[nodiscard]] bool consumePrimaryThreadWake() noexcept;
    [[nodiscard]] std::uint32_t consumePrimaryThreadWakeResult() noexcept;
    [[nodiscard]] bool advanceVirtualTime(std::uint64_t elapsedMilliseconds) noexcept;
    [[nodiscard]] std::uint64_t virtualTimeMilliseconds() const noexcept;
    [[nodiscard]] bool nextWaitDeadlineMilliseconds(
        std::uint64_t& deadlineMilliseconds) const noexcept;
    [[nodiscard]] std::uint32_t currentThreadId() const noexcept;
    [[nodiscard]] std::uint32_t primaryThreadId() const noexcept;
    [[nodiscard]] std::size_t threadCount() const noexcept;
    // Detaches every attached worker while its stack is still mapped, then
    // releases all worker stacks. Call before destroying lifecycle callbacks.
    [[nodiscard]] bool shutdown(std::string& error) noexcept;
    void setCurrentThreadChangedCallback(
        std::function<void(std::uint32_t)> callback);
    void setCurrentThreadContextChangedCallback(
        std::function<void(std::uint32_t, std::uint64_t)> callback);
    // The creation hook runs before the thread becomes runnable and may set
    // its GS base after constructing its TEB/TLS state. A failed hook must
    // roll back any resources it allocated.
    void setThreadCreatedCallback(std::function<bool(
        std::uint32_t, std::uint64_t, std::uint64_t,
        cpu::CpuState64&, std::uint32_t&)> callback);
    // Called exactly once after execution ends, before the worker stack is
    // released. The hook may run DLL_THREAD_DETACH/TLS callbacks.
    void setThreadTerminatedCallback(std::function<bool(
        std::uint32_t, cpu::CpuState64&, std::string&)> callback);

private:
    struct Thread {
        std::uint32_t id{0U};
        std::uint64_t stackBase{0U};
        std::uint64_t stackSize{0U};
        cpu::CpuState64 state{};
        GuestThreadState64 status{GuestThreadState64::ready};
        std::uint32_t exitCode{kGuestThreadStillActive64};
        std::uint64_t instructionsExecuted{0U};
        bool handleOpen{true};
        bool lifecycleAttached{false};
        std::uint32_t waitingOnThreadId{0U};
        std::uint64_t waitDeadlineMilliseconds{0U};
        std::uint32_t waitResult{0U};
        std::string error;
    };
    [[nodiscard]] Thread* findThread(std::uint32_t id) noexcept;
    [[nodiscard]] const Thread* findThread(std::uint32_t id) const noexcept;
    [[nodiscard]] bool isExecutableAddress(std::uint64_t address) const noexcept;
    void releaseStack(Thread& thread) noexcept;
    void notifyCurrentThreadChanged() noexcept;

    cpu::Memory64* memory_{nullptr};
    const GuestApiDispatcher64* dispatcher_{nullptr};
    std::vector<GuestCodeRegion64> codeRegions_;
    std::deque<Thread> threads_;
    std::size_t nextThreadIndex_{0U};
    std::uint32_t nextThreadId_{2U};
    std::uint32_t primaryThreadId_{1U};
    std::uint32_t currentThreadId_{1U};
    std::uint32_t primaryWaitingOnThreadId_{0U};
    bool primaryThreadWakePending_{false};
    std::uint64_t primaryWaitDeadlineMilliseconds_{0U};
    std::uint32_t primaryWakeResult_{0U};
    std::uint64_t virtualTimeMilliseconds_{0U};
    std::uint64_t exitAddress_{0U};
    std::uint64_t defaultStackSize_{64U * 1024U};
    std::uint64_t nextStackBase_{0x0000000074000000ULL};
    std::function<void(std::uint32_t)> currentThreadChangedCallback_;
    std::function<void(std::uint32_t, std::uint64_t)>
        currentThreadContextChangedCallback_;
    std::function<bool(std::uint32_t, std::uint64_t, std::uint64_t,
                       cpu::CpuState64&, std::uint32_t&)> threadCreatedCallback_;
    std::function<bool(std::uint32_t, cpu::CpuState64&, std::string&)>
        threadTerminatedCallback_;
    std::string initializationError_;
    bool valid_{false};
    bool shutdown_{false};
    bool shutdownSucceeded_{false};
};

} // namespace wincompat::runtime
