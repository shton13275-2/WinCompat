#pragma once

#include "wincompat/runtime/GuestProcessStartup64.hpp"
#include "wincompat/runtime/GuestThreadScheduler64.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wincompat::runtime {

enum class GuestProcessExecutionState64 {
    ready,
    yielded,
    completed,
    failed
};

struct GuestProcessExecutionStep64 {
    GuestProcessExecutionState64 state{GuestProcessExecutionState64::failed};
    cpu::ExecutionResult64 execution;
    std::uint64_t exitCode{0U};
    std::string error;

    [[nodiscard]] bool isRunnable() const noexcept {
        return state == GuestProcessExecutionState64::ready ||
               state == GuestProcessExecutionState64::yielded;
    }
};

// Resumable primary-thread execution. The session owns the architectural
// state between bounded quanta; it does not own memory, code regions, or the
// dispatcher, which must remain alive for each runQuantum call.
class GuestProcessExecutionSession64 {
public:
    explicit GuestProcessExecutionSession64(
        const GuestProcessStartupResult64& startup);

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] const cpu::CpuState64& cpuState() const noexcept;
    [[nodiscard]] std::uint64_t instructionsExecuted() const noexcept;
    void setReturnValue(std::uint64_t value) noexcept;

    [[nodiscard]] GuestProcessExecutionStep64 runQuantum(
        cpu::Memory64& memory,
        std::span<const GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t exitAddress,
        std::uint64_t instructionBudget);

private:
    cpu::CpuState64 state_{};
    std::uint64_t instructionsExecuted_{0U};
    bool valid_{false};
    bool terminal_{false};
    std::string initializationError_;
};

struct GuestProcessExecutionResult64 {
    bool success{false};
    std::uint64_t exitCode{0U};
    cpu::ExecutionResult64 execution;
    std::string error;
};

// Compatibility one-shot API. A budget exhaustion remains a failure here;
// callers that need to resume should use GuestProcessExecutionSession64.
[[nodiscard]] GuestProcessExecutionResult64 executeGuestProcess64(
    cpu::Memory64& memory,
    const GuestProcessStartupResult64& startup,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit = 1000000U);


struct GuestProcessCoordinatorStep64 {
    bool ranPrimary{false};
    bool ranWorker{false};
    bool primaryBlocked{false};
    bool deadlocked{false};
    bool waitingForVirtualTime{false};
    std::uint64_t nextWaitDeadlineMilliseconds{0U};
    std::string error;
    GuestProcessExecutionStep64 primary;
    GuestThreadStep64 worker;
};

// Single-threaded coordinator for the primary session and cooperative workers.
// Each call executes at most one bounded quantum. A yielded primary wait is
// parked while worker quanta run; the primary resumes only after its target exits.
class GuestProcessThreadCoordinator64 {
public:
    GuestProcessThreadCoordinator64(
        GuestProcessExecutionSession64& primary,
        GuestThreadScheduler64& workers,
        cpu::Memory64& memory,
        std::span<const GuestCodeRegion64> codeRegions,
        const GuestApiDispatcher64& dispatcher,
        std::uint64_t exitAddress);

    [[nodiscard]] GuestProcessCoordinatorStep64 runNextQuantum(
        std::uint64_t instructionBudget);
    // Host runners feed monotonic elapsed time here; due waits are resumed
    // by the next coordinator quantum without bypassing scheduler state.
    [[nodiscard]] bool advanceVirtualTime(
        std::uint64_t elapsedMilliseconds) noexcept;
    [[nodiscard]] std::uint64_t virtualTimeMilliseconds() const noexcept;
    [[nodiscard]] bool shutdown(std::string& error) noexcept;

private:
    GuestProcessExecutionSession64* primary_{nullptr};
    GuestThreadScheduler64* workers_{nullptr};
    cpu::Memory64* memory_{nullptr};
    std::vector<GuestCodeRegion64> codeRegions_;
    const GuestApiDispatcher64* dispatcher_{nullptr};
    std::uint64_t exitAddress_{0U};
    bool workerTurn_{false};
    bool shutdown_{false};
    std::string initializationError_;
};

} // namespace wincompat::runtime
