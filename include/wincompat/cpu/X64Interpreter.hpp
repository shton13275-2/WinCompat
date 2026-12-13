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
    memoryFault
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

// RIP is an offset into the supplied code buffer. The memory overload uses
// Memory64 for guest data operands; instruction fetch remains bounded by code.
[[nodiscard]] ExecutionResult64 run64(
    std::span<const std::uint8_t> code,
    CpuState64 initialState = {},
    std::uint64_t instructionLimit = 100000U);

[[nodiscard]] ExecutionResult64 run64(
    std::span<const std::uint8_t> code,
    Memory64& memory,
    CpuState64 initialState = {},
    std::uint64_t instructionLimit = 100000U);

} // namespace wincompat::cpu
