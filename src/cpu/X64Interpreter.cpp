#include "wincompat/cpu/X64Interpreter.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>

namespace wincompat::cpu {
namespace {

constexpr std::uint64_t kArithmeticFlags =
    flags64::carry | flags64::parity | flags64::auxiliaryCarry |
    flags64::zero | flags64::sign | flags64::overflow;

[[nodiscard]] bool hasRange(std::span<const std::uint8_t> code,
                            std::size_t offset,
                            std::size_t length) noexcept {
    return offset <= code.size() && length <= code.size() - offset;
}

[[nodiscard]] std::uint32_t readU32(std::span<const std::uint8_t> code,
                                    std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(code[offset]) |
           (static_cast<std::uint32_t>(code[offset + 1U]) << 8U) |
           (static_cast<std::uint32_t>(code[offset + 2U]) << 16U) |
           (static_cast<std::uint32_t>(code[offset + 3U]) << 24U);
}

[[nodiscard]] std::uint64_t readU64(std::span<const std::uint8_t> code,
                                    std::size_t offset) noexcept {
    std::uint64_t value = 0U;
    for (unsigned int i = 0U; i < 8U; ++i) {
        value |= static_cast<std::uint64_t>(code[offset + i]) << (i * 8U);
    }
    return value;
}

[[nodiscard]] bool evenParity(std::uint64_t value) noexcept {
    auto byte = static_cast<std::uint8_t>(value & 0xFFU);
    byte ^= static_cast<std::uint8_t>(byte >> 4U);
    byte &= 0x0FU;
    return ((0x9669U >> byte) & 1U) != 0U;
}

void updateCommonFlags(CpuState64& state, std::uint64_t result) noexcept {
    if (result == 0U) state.rflags |= flags64::zero;
    if ((result & (1ULL << 63U)) != 0U) state.rflags |= flags64::sign;
    if (evenParity(result)) state.rflags |= flags64::parity;
}

void updateAddFlags(CpuState64& state, std::uint64_t left,
                    std::uint64_t right, std::uint64_t result) noexcept {
    state.rflags &= ~kArithmeticFlags;
    state.rflags |= flags64::reserved;
    updateCommonFlags(state, result);
    if (result < left) state.rflags |= flags64::carry;
    if (((left ^ right ^ result) & 0x10U) != 0U)
        state.rflags |= flags64::auxiliaryCarry;
    if (((~(left ^ right) & (left ^ result)) & (1ULL << 63U)) != 0U)
        state.rflags |= flags64::overflow;
}

void updateSubFlags(CpuState64& state, std::uint64_t left,
                    std::uint64_t right, std::uint64_t result) noexcept {
    state.rflags &= ~kArithmeticFlags;
    state.rflags |= flags64::reserved;
    updateCommonFlags(state, result);
    if (left < right) state.rflags |= flags64::carry;
    if (((left ^ right ^ result) & 0x10U) != 0U)
        state.rflags |= flags64::auxiliaryCarry;
    if ((((left ^ right) & (left ^ result)) & (1ULL << 63U)) != 0U)
        state.rflags |= flags64::overflow;
}

[[nodiscard]] ExecutionResult64 failure(CpuState64 state, StopReason64 reason,
                                        std::uint64_t executed,
                                        const char* message) {
    return ExecutionResult64{state, reason, executed, message};
}

} // namespace

ExecutionResult64 run64(std::span<const std::uint8_t> code,
                        CpuState64 initialState,
                        std::uint64_t instructionLimit) {
    if (code.size() > std::numeric_limits<std::uint64_t>::max() ||
        initialState.rip > static_cast<std::uint64_t>(code.size())) {
        return failure(initialState, StopReason64::invalidState, 0U,
                       "Initial RIP is outside the code buffer");
    }

    auto state = initialState;
    state.rflags |= flags64::reserved;
    std::uint64_t executed = 0U;

    while (state.rip < static_cast<std::uint64_t>(code.size())) {
        if (executed >= instructionLimit) {
            return failure(state, StopReason64::instructionLimit, executed,
                           "Instruction budget exhausted");
        }

        auto cursor = static_cast<std::size_t>(state.rip);
        bool hasRex = false;
        std::uint8_t rex = 0U;
        if (code[cursor] >= 0x40U && code[cursor] <= 0x4FU) {
            hasRex = true;
            rex = code[cursor++];
            if (!hasRange(code, cursor, 1U)) {
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated REX-prefixed instruction");
            }
        }

        const auto opcode = code[cursor++];
        if (opcode == 0x90U && !hasRex) {
            state.rip = static_cast<std::uint64_t>(cursor);
        } else if (opcode >= 0xB8U && opcode <= 0xBFU &&
                   hasRex && (rex & 0x08U) != 0U) {
            if (!hasRange(code, cursor, 8U)) {
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated MOV r64,imm64");
            }
            const auto lowRegister = static_cast<std::size_t>(opcode - 0xB8U);
            const auto registerNumber =
                lowRegister + (((rex & 0x01U) != 0U) ? 8U : 0U);
            state.registers[registerNumber] = readU64(code, cursor);
            cursor += 8U;
            state.rip = static_cast<std::uint64_t>(cursor);
        } else if ((opcode == 0x05U || opcode == 0x2DU) &&
                   hasRex && (rex & 0x08U) != 0U) {
            if (!hasRange(code, cursor, 4U)) {
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated 64-bit arithmetic immediate");
            }
            const auto raw = readU32(code, cursor);
            const auto signedImmediate = static_cast<std::int64_t>(
                static_cast<std::int32_t>(raw));
            const auto immediate = static_cast<std::uint64_t>(signedImmediate);
            const auto left = state.registers[registerIndex(Register64::rax)];
            const auto result = opcode == 0x05U
                ? left + immediate : left - immediate;
            state.registers[registerIndex(Register64::rax)] = result;
            if (opcode == 0x05U) {
                updateAddFlags(state, left, immediate, result);
            } else {
                updateSubFlags(state, left, immediate, result);
            }
            cursor += 4U;
            state.rip = static_cast<std::uint64_t>(cursor);
        } else {
            return failure(state, StopReason64::invalidOpcode, executed,
                           "Unsupported x64 opcode or prefix combination");
        }
        ++executed;
    }

    return ExecutionResult64{state, StopReason64::completed, executed, {}};
}

} // namespace wincompat::cpu
