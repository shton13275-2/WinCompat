#pragma once

#include "wincompat/cpu/CpuState64.hpp"

#include <cstdint>
#include <span>
#include <string>

namespace wincompat::cpu {

enum class StopReason64 {
    completed,
    instructionLimit,
    invalidOpcode,
    truncatedInstruction,
    invalidState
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

// Initial register-only x64 subset: NOP, REX.W MOV r64,imm64,
// and REX.W ADD/SUB RAX,imm32. RIP is an offset into the supplied buffer.
[[nodiscard]] ExecutionResult64 run64(
    std::span<const std::uint8_t> code,
    CpuState64 initialState = {},
    std::uint64_t instructionLimit = 100000U);

} // namespace wincompat::cpu
