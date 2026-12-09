#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>

namespace wincompat::cpu {
namespace {

constexpr std::uint32_t kArithmeticFlags =
    eflags::carry | eflags::parity | eflags::auxiliaryCarry |
    eflags::zero | eflags::sign | eflags::overflow;

[[nodiscard]] bool hasRange(std::span<const std::uint8_t> bytes,
                            std::size_t offset,
                            std::size_t length) noexcept {
    return offset <= bytes.size() && length <= bytes.size() - offset;
}

[[nodiscard]] std::uint32_t readU32(
    std::span<const std::uint8_t> bytes,
    std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(bytes[offset]) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3]) << 24U);
}

[[nodiscard]] bool hasEvenParity(std::uint32_t value) noexcept {
    auto byte = static_cast<std::uint8_t>(value & 0xFFU);
    byte ^= static_cast<std::uint8_t>(byte >> 4U);
    byte &= 0x0FU;
    return ((0x9669U >> byte) & 1U) != 0U;
}

void updateCommonFlags(CpuState32& state, std::uint32_t result) noexcept {
    if (result == 0U) {
        state.eflags |= eflags::zero;
    }
    if ((result & 0x80000000U) != 0U) {
        state.eflags |= eflags::sign;
    }
    if (hasEvenParity(result)) {
        state.eflags |= eflags::parity;
    }
}

void updateAddFlags(CpuState32& state,
                    std::uint32_t left,
                    std::uint32_t right,
                    std::uint32_t result,
                    bool carryOut) noexcept {
    state.eflags &= ~kArithmeticFlags;
    state.eflags |= eflags::reserved;
    updateCommonFlags(state, result);

    if (carryOut) {
        state.eflags |= eflags::carry;
    }
    if (((left ^ right ^ result) & 0x10U) != 0U) {
        state.eflags |= eflags::auxiliaryCarry;
    }
    if (((~(left ^ right) & (left ^ result)) & 0x80000000U) != 0U) {
        state.eflags |= eflags::overflow;
    }
}

void updateSubFlags(CpuState32& state,
                    std::uint32_t left,
                    std::uint32_t right,
                    std::uint32_t result) noexcept {
    state.eflags &= ~kArithmeticFlags;
    state.eflags |= eflags::reserved;
    updateCommonFlags(state, result);

    if (left < right) {
        state.eflags |= eflags::carry;
    }
    if (((left ^ right ^ result) & 0x10U) != 0U) {
        state.eflags |= eflags::auxiliaryCarry;
    }
    if ((((left ^ right) & (left ^ result)) & 0x80000000U) != 0U) {
        state.eflags |= eflags::overflow;
    }
}

[[nodiscard]] ExecutionResult failure(CpuState32 state,
                                      StopReason reason,
                                      std::uint64_t executed,
                                      const char* message) {
    ExecutionResult result{};
    result.state = state;
    result.reason = reason;
    result.instructionsExecuted = executed;
    result.error = message;
    return result;
}

} // namespace

ExecutionResult run32(std::span<const std::uint8_t> code,
                      CpuState32 initialState,
                      std::uint64_t instructionLimit) {
    if (code.size() > std::numeric_limits<std::uint32_t>::max()) {
        return failure(initialState, StopReason::programTooLarge, 0,
                       "Program is too large for the 32-bit instruction pointer");
    }
    if (static_cast<std::size_t>(initialState.eip) > code.size()) {
        return failure(initialState, StopReason::invalidState, 0,
                       "Initial EIP is outside the code buffer");
    }

    initialState.eflags |= eflags::reserved;
    auto state = initialState;
    std::uint64_t executed = 0;

    while (static_cast<std::size_t>(state.eip) < code.size()) {
        if (executed >= instructionLimit) {
            return failure(state, StopReason::instructionLimit, executed,
                           "Instruction budget exhausted");
        }

        const auto instructionOffset = static_cast<std::size_t>(state.eip);
        const auto opcode = code[instructionOffset];

        if (opcode == 0x90U) { // NOP
            ++state.eip;
        } else if (opcode >= 0xB8U && opcode <= 0xBFU) { // MOV r32, imm32
            if (!hasRange(code, instructionOffset, 5U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated MOV immediate");
            }
            const auto registerIndex =
                static_cast<std::size_t>(opcode - 0xB8U);
            state.registers[registerIndex] =
                readU32(code, instructionOffset + 1U);
            state.eip += 5U;
        } else if (opcode == 0x05U || opcode == 0x2DU) {
            // ADD EAX, imm32 / SUB EAX, imm32
            if (!hasRange(code, instructionOffset, 5U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated arithmetic immediate");
            }

            const auto immediate = readU32(code, instructionOffset + 1U);
            const auto left = state.registers[
                static_cast<std::size_t>(Register32::eax)];

            if (opcode == 0x05U) {
                const auto wideResult =
                    static_cast<std::uint64_t>(left) + immediate;
                const auto result = static_cast<std::uint32_t>(wideResult);
                state.registers[static_cast<std::size_t>(Register32::eax)] =
                    result;
                updateAddFlags(state, left, immediate, result,
                               (wideResult >> 32U) != 0U);
            } else {
                const auto result =
                    static_cast<std::uint32_t>(left - immediate);
                state.registers[static_cast<std::size_t>(Register32::eax)] =
                    result;
                updateSubFlags(state, left, immediate, result);
            }
            state.eip += 5U;
        } else {
            return failure(state, StopReason::invalidOpcode, executed,
                           "Unsupported x86 opcode");
        }

        ++executed;
    }

    ExecutionResult result{};
    result.state = state;
    result.reason = StopReason::completed;
    result.instructionsExecuted = executed;
    return result;
}

} // namespace wincompat::cpu
