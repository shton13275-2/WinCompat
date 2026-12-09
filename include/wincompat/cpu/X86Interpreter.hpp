#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace wincompat::cpu {

enum class Register32 : std::size_t {
    eax = 0,
    ecx = 1,
    edx = 2,
    ebx = 3,
    esp = 4,
    ebp = 5,
    esi = 6,
    edi = 7
};

namespace eflags {
inline constexpr std::uint32_t carry = 1U << 0U;
inline constexpr std::uint32_t reserved = 1U << 1U;
inline constexpr std::uint32_t parity = 1U << 2U;
inline constexpr std::uint32_t auxiliaryCarry = 1U << 4U;
inline constexpr std::uint32_t zero = 1U << 6U;
inline constexpr std::uint32_t sign = 1U << 7U;
inline constexpr std::uint32_t overflow = 1U << 11U;
} // namespace eflags

struct CpuState32 {
    std::array<std::uint32_t, 8> registers{};
    std::uint32_t eip{0};
    std::uint32_t eflags{eflags::reserved};
};

enum class StopReason {
    completed,
    instructionLimit,
    invalidOpcode,
    truncatedInstruction,
    invalidState,
    programTooLarge
};

struct ExecutionResult {
    CpuState32 state{};
    StopReason reason{StopReason::completed};
    std::uint64_t instructionsExecuted{0};
    std::string error;

    [[nodiscard]] bool completed() const noexcept {
        return reason == StopReason::completed;
    }
};

// Executes a deliberately small 32-bit x86 subset in virtual registers only.
// Supported instructions: NOP, MOV r32, imm32, ADD EAX, imm32, SUB EAX, imm32.
// No host code, memory operands, branches, system calls, or privileged
// instructions are executed. The instruction limit is a hard per-call budget.
[[nodiscard]] ExecutionResult run32(
    std::span<const std::uint8_t> code,
    CpuState32 initialState = {},
    std::uint64_t instructionLimit = 100000);

} // namespace wincompat::cpu
