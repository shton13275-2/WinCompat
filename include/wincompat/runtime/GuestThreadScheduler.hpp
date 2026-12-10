#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/cpu/X86Interpreter.hpp"
#include "wincompat/runtime/GuestApiDispatcher.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace wincompat::runtime {

inline constexpr std::uint32_t kGuestThreadReturnAddress =
    kGuestApiThreadExitAddress;
inline constexpr std::uint32_t kGuestInfiniteWait = 0xFFFFFFFFU;
inline constexpr std::uint32_t kGuestStillActive = 259U;
inline constexpr std::uint32_t kGuestErrorInvalidHandle = 6U;
inline constexpr std::uint32_t kGuestErrorInvalidParameter = 87U;
inline constexpr std::uint32_t kGuestErrorNotEnoughMemory = 8U;
inline constexpr std::uint32_t kGuestApcReturnAddress = 0xFFFFFFF8U;
inline constexpr std::uint32_t kGuestTlsOutOfIndexes = 0xFFFFFFFFU;
inline constexpr std::size_t kGuestTlsMaximumSlots = 64U;

enum class GuestThreadState32 {
    ready,
    running,
    waiting,
    terminated,
    failed
};

struct GuestThreadInfo32 {
    std::uint32_t threadId{0U};
    GuestThreadState32 state{GuestThreadState32::ready};
    std::uint32_t exitCode{kGuestStillActive};
    std::uint64_t instructionsExecuted{0U};
    bool handleOpen{false};
    std::string error;
};

struct GuestThreadStep32 {
    bool ranThread{false};
    std::uint32_t threadId{0U};
    std::uint64_t instructionsExecuted{0U};
    GuestThreadState32 state{GuestThreadState32::ready};
    std::string error;
};

// Deterministic cooperative scheduler for bounded PE32 guest threads.
// Each thread owns independent CPU state and a guest stack. Ready threads run
// in round-robin instruction quanta; API calls use the shared dispatcher.
class GuestThreadScheduler32 {
public:
    GuestThreadScheduler32(
        cpu::Memory32& memory,
        const GuestApiDispatcher& dispatcher,
        std::span<const GuestCodeRegion32> codeRegions,
        std::uint32_t primaryThreadId = 1U,
        std::uint32_t defaultStackSize = 64U * 1024U,
        std::uint32_t firstStackBase = 0x70000000U);

    ~GuestThreadScheduler32();

    GuestThreadScheduler32(const GuestThreadScheduler32&) = delete;
    GuestThreadScheduler32& operator=(const GuestThreadScheduler32&) = delete;
    GuestThreadScheduler32(GuestThreadScheduler32&&) = delete;
    GuestThreadScheduler32& operator=(GuestThreadScheduler32&&) = delete;

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] const std::string& initializationError() const noexcept;

    [[nodiscard]] bool createThread(
        std::uint32_t startAddress,
        std::uint32_t parameter,
        std::uint32_t& threadHandle,
        std::uint32_t& error,
        std::uint32_t stackSize = 0U);

    [[nodiscard]] GuestThreadStep32 runNextQuantum(
        std::uint64_t instructionBudget = 1000U);

    // Yields one bounded quantum to another ready guest thread, if any.
    [[nodiscard]] bool yieldCurrentThread(
        std::uint64_t instructionBudget,
        bool& anotherThreadRan);

    // Sleeps against the host monotonic clock while cooperatively scheduling
    // other guest threads. INFINITE is intentionally rejected.
    [[nodiscard]] bool sleepCurrentThread(
        std::uint32_t milliseconds,
        std::uint64_t totalInstructionBudget);

    // Queues a bounded guest APC for delivery by the target thread during an
    // alertable wait. Callbacks execute on the target's guest stack.
    [[nodiscard]] bool queueUserApc(
        std::uint32_t threadHandle,
        std::uint32_t callbackAddress,
        std::uint32_t data,
        std::uint32_t& error);

    [[nodiscard]] bool sleepCurrentThreadEx(
        cpu::CpuState32& state,
        cpu::Stack32& stack,
        std::uint32_t milliseconds,
        bool alertable,
        std::uint64_t totalInstructionBudget,
        bool& ioCompletion);

    // Cooperatively runs other ready threads until condition becomes true or
    // no runnable thread / the global instruction budget is exhausted.
    [[nodiscard]] bool runUntilCondition(
        const std::function<bool()>& condition,
        std::uint64_t totalInstructionBudget,
        bool& conditionSatisfied);

    [[nodiscard]] bool runUntilConditionFor(
        const std::function<bool()>& condition,
        std::uint32_t timeoutMilliseconds,
        std::uint64_t totalInstructionBudget,
        bool& conditionSatisfied);

    // Alertable wait used by WaitForSingleObjectEx/WaitForMultipleObjectsEx.
    // A queued APC is dispatched on the waiting guest thread before the wait
    // reports an object signal or timeout.
    [[nodiscard]] bool runUntilConditionAlertableFor(
        const std::function<bool()>& condition,
        std::uint32_t timeoutMilliseconds,
        std::uint64_t totalInstructionBudget,
        cpu::CpuState32& state,
        cpu::Stack32& stack,
        bool& conditionSatisfied,
        bool& ioCompletion);

    // INFINITE waits cooperatively schedule ready threads under an instruction
    // budget. Finite waits use a monotonic host-clock deadline.
    [[nodiscard]] bool waitForThread(
        std::uint32_t threadHandle,
        std::uint32_t timeoutMilliseconds,
        std::uint64_t totalInstructionBudget,
        bool& signaled,
        std::uint32_t& error);

    [[nodiscard]] bool getThreadInfo(
        std::uint32_t threadHandle,
        GuestThreadInfo32& info,
        std::uint32_t& error) const noexcept;

    // Closing an active handle does not stop execution. Its stack is released
    // once the thread terminates.
    [[nodiscard]] bool closeThread(
        std::uint32_t threadHandle,
        std::uint32_t& error) noexcept;

    [[nodiscard]] std::uint32_t currentThreadId() const noexcept;
    [[nodiscard]] std::uint32_t primaryThreadId() const noexcept;
    [[nodiscard]] std::size_t threadCount() const noexcept;
    [[nodiscard]] bool setThreadFsBase(
        std::uint32_t threadId, std::uint32_t fsBase) noexcept;
    [[nodiscard]] std::uint32_t threadFsBase(
        std::uint32_t threadId) const noexcept;
    // Returns the active scheduler-owned stack for a child thread.
    [[nodiscard]] cpu::Stack32* threadStack(
        std::uint32_t threadId) noexcept;
    [[nodiscard]] std::span<const GuestCodeRegion32> executableRegions() const noexcept;

    // Lets the process runtime handle a child-thread access violation before
    // the scheduler marks the thread as failed.
    void setThreadFaultHandler(
        std::function<bool(
            std::uint32_t, cpu::ExecutionResult&, cpu::Stack32&, std::uint64_t)> callback);

    // TLS indexes are process-wide while each guest thread owns independent
    // values. New threads observe zero until a value is assigned.
    [[nodiscard]] bool allocateTlsIndex(std::uint32_t& index) noexcept;
    [[nodiscard]] bool freeTlsIndex(std::uint32_t index) noexcept;
    [[nodiscard]] bool getTlsValue(
        std::uint32_t index, std::uint32_t& value) const noexcept;
    [[nodiscard]] bool setTlsValue(
        std::uint32_t index, std::uint32_t value) noexcept;
    void setTlsValueChangedCallback(
        std::function<void(std::uint32_t, std::uint32_t, std::uint32_t)> callback);

    void setCurrentThreadChangedCallback(
        std::function<void(std::uint32_t)> callback);
    void setThreadCreatedCallback(
        std::function<bool(
            std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t&)> callback);
    void setThreadTerminatedCallback(
        std::function<void(std::uint32_t)> callback);

private:
    struct PendingApc {
        std::uint32_t callbackAddress{0U};
        std::uint32_t data{0U};
    };

    struct Thread {
        std::uint32_t id{0U};
        std::uint32_t stackBase{0U};
        std::uint32_t stackSize{0U};
        std::unique_ptr<cpu::Stack32> stack;
        cpu::CpuState32 cpuState{};
        GuestThreadState32 state{GuestThreadState32::ready};
        std::uint32_t exitCode{kGuestStillActive};
        std::uint64_t instructionsExecuted{0U};
        bool handleOpen{true};
        std::string error;
        std::deque<PendingApc> pendingApcs;
    };

    [[nodiscard]] Thread* findThread(std::uint32_t id) noexcept;
    [[nodiscard]] const Thread* findThread(std::uint32_t id) const noexcept;
    [[nodiscard]] bool isExecutableAddress(std::uint32_t address) const noexcept;
    void releaseStack(Thread& thread) noexcept;
    [[nodiscard]] bool deliverNextUserApc(
        cpu::CpuState32& state,
        cpu::Stack32& stack,
        bool& delivered);
    void notifyCurrentThreadChanged() noexcept;
    void notifyThreadTerminated(std::uint32_t threadId) noexcept;

    cpu::Memory32* memory_{nullptr};
    const GuestApiDispatcher* dispatcher_{nullptr};
    std::vector<GuestCodeRegion32> codeRegions_;
    std::deque<Thread> threads_;
    std::size_t nextThreadIndex_{0U};
    std::uint32_t nextThreadId_{2U};
    std::uint32_t nextStackBase_{0x70000000U};
    std::uint32_t defaultStackSize_{64U * 1024U};
    std::uint32_t currentThreadId_{1U};
    std::uint32_t primaryThreadId_{1U};
    std::uint32_t primaryFsBase_{0U};
    std::function<void(std::uint32_t)> currentThreadChangedCallback_;
    std::function<bool(
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t&)>
        threadCreatedCallback_;
    std::function<void(std::uint32_t)> threadTerminatedCallback_;
    std::function<bool(
        std::uint32_t, cpu::ExecutionResult&, cpu::Stack32&, std::uint64_t)>
        threadFaultHandler_;
    std::function<void(std::uint32_t, std::uint32_t, std::uint32_t)>
        tlsValueChangedCallback_;
    std::array<bool, kGuestTlsMaximumSlots> tlsIndexAllocated_{};
    std::unordered_map<
        std::uint32_t, std::unordered_map<std::uint32_t, std::uint32_t>>
        tlsValuesByThread_;
    std::string initializationError_;
    bool valid_{false};
};

} // namespace wincompat::runtime
