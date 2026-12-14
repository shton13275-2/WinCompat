#pragma once

#include "wincompat/runtime/GuestProcessStartup64.hpp"

#include <cstdint>
#include <span>
#include <string>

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

} // namespace wincompat::runtime
