#pragma once

#include "wincompat/cpu/CpuState64.hpp"
#include "wincompat/cpu/Memory64.hpp"

#include <cstdint>
#include <span>
#include <string>

namespace wincompat::cpu {

enum class StopReason64 {
    completed,
    instructionLimit,
    invalidOpcode,
    truncatedInstruction,
    invalidState,
    invalidBranchTarget,
    memoryFault,
    externalCall,
    externalBranch,
    externalReturn,
    apiDispatchFailed,
    apiYielded
};

struct ExecutionResult64 {
    CpuState64 state{};
    StopReason64 reason{StopReason64::completed};
    std::uint64_t instructionsExecuted{0U};
    std::string error;

    [[nodiscard]] bool completed() const noexcept {
        return reason == StopReason64::completed;
    }
};

// The span overloads use an offset RIP. The Memory64 overload also uses
// Memory64 for data operands, while instruction fetch remains bounded by code.
// run64FromMemory uses an absolute guest RIP and requires an executable region.
[[nodiscard]] ExecutionResult64 run64(
    std::span<const std::uint8_t> code,
    CpuState64 initialState = {},
    std::uint64_t instructionLimit = 100000U);

[[nodiscard]] ExecutionResult64 run64(
    std::span<const std::uint8_t> code,
    Memory64& memory,
    CpuState64 initialState = {},
    std::uint64_t instructionLimit = 100000U);

// Executes from one contiguous executable guest-memory region. RIP and all
// control-flow targets are absolute guest addresses. Calls, branches, and
// returns leaving this region yield an external handoff stop reason.
[[nodiscard]] ExecutionResult64 run64FromMemory(
    Memory64& memory,
    std::uint64_t codeBase,
    std::uint64_t codeSize,
    CpuState64 initialState = {},
    std::uint64_t instructionLimit = 100000U);

} // namespace wincompat::cpu
