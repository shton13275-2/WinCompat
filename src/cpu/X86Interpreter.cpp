#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>

namespace wincompat::cpu {
namespace {

constexpr std::size_t kEax = static_cast<std::size_t>(Register32::eax);
constexpr std::size_t kEsp = static_cast<std::size_t>(Register32::esp);
constexpr std::uint32_t kArithmeticFlags =
    flags::carry | flags::parity | flags::auxiliaryCarry |
    flags::zero | flags::sign | flags::overflow;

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
        state.eflags |= flags::zero;
    }
    if ((result & 0x80000000U) != 0U) {
        state.eflags |= flags::sign;
    }
    if (hasEvenParity(result)) {
        state.eflags |= flags::parity;
    }
}

void updateAddFlags(CpuState32& state,
                    std::uint32_t left,
                    std::uint32_t right,
                    std::uint32_t result,
                    bool carryOut) noexcept {
    state.eflags &= ~kArithmeticFlags;
    state.eflags |= flags::reserved;
    updateCommonFlags(state, result);

    if (carryOut) {
        state.eflags |= flags::carry;
    }
    if (((left ^ right ^ result) & 0x10U) != 0U) {
        state.eflags |= flags::auxiliaryCarry;
    }
    if (((~(left ^ right) & (left ^ result)) & 0x80000000U) != 0U) {
        state.eflags |= flags::overflow;
    }
}

void updateSubFlags(CpuState32& state,
                    std::uint32_t left,
                    std::uint32_t right,
                    std::uint32_t result) noexcept {
    state.eflags &= ~kArithmeticFlags;
    state.eflags |= flags::reserved;
    updateCommonFlags(state, result);

    if (left < right) {
        state.eflags |= flags::carry;
    }
    if (((left ^ right ^ result) & 0x10U) != 0U) {
        state.eflags |= flags::auxiliaryCarry;
    }
    if ((((left ^ right) & (left ^ result)) & 0x80000000U) != 0U) {
        state.eflags |= flags::overflow;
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

[[nodiscard]] ExecutionResult run32Impl(
    std::span<const std::uint8_t> code,
    CpuState32 initialState,
    std::uint64_t instructionLimit,
    Memory32* memory,
    Stack32* stack) {
    if (code.size() > std::numeric_limits<std::uint32_t>::max()) {
        return failure(initialState, StopReason::programTooLarge, 0,
                       "Program is too large for the 32-bit instruction pointer");
    }
    if (static_cast<std::size_t>(initialState.eip) > code.size()) {
        return failure(initialState, StopReason::invalidState, 0,
                       "Initial EIP is outside the code buffer");
    }

    if ((memory == nullptr) != (stack == nullptr)) {
        return failure(initialState, StopReason::invalidState, 0,
                       "Memory and stack must be provided together");
    }
    if (memory != nullptr) {
        if (!stack->valid() || !stack->usesMemory(*memory)) {
            return failure(initialState, StopReason::invalidState, 0,
                           "Stack must be valid and mapped in the supplied memory");
        }
        if (initialState.registers[kEsp] == 0U) {
            initialState.registers[kEsp] = stack->stackPointer();
        } else if (initialState.registers[kEsp] != stack->stackPointer()) {
            return failure(initialState, StopReason::invalidState, 0,
                           "Initial ESP does not match the guest stack pointer");
        }
    }

    initialState.eflags |= flags::reserved;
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
            const auto immediate = readU32(code, instructionOffset + 1U);
            if (memory != nullptr && registerIndex == kEsp &&
                immediate != stack->stackPointer()) {
                return failure(state, StopReason::invalidState, executed,
                               "MOV ESP,imm is outside the current stack");
            }
            state.registers[registerIndex] = immediate;
            state.eip += 5U;
        } else if (opcode == 0x05U || opcode == 0x2DU || opcode == 0x3DU) {
            // ADD/SUB/CMP EAX, imm32
            if (!hasRange(code, instructionOffset, 5U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated arithmetic immediate");
            }

            const auto immediate = readU32(code, instructionOffset + 1U);
            const auto left = state.registers[kEax];
            const auto result = static_cast<std::uint32_t>(left - immediate);

            if (opcode == 0x05U) {
                const auto wideResult =
                    static_cast<std::uint64_t>(left) + immediate;
                const auto sum = static_cast<std::uint32_t>(wideResult);
                state.registers[kEax] = sum;
                updateAddFlags(state, left, immediate, sum,
                               (wideResult >> 32U) != 0U);
            } else {
                updateSubFlags(state, left, immediate, result);
                if (opcode == 0x2DU) {
                    state.registers[kEax] = result;
                }
            }
            state.eip += 5U;
        } else if (opcode == 0xA1U || opcode == 0xA3U) {
            // MOV EAX,[moffs32] / MOV [moffs32],EAX
            if (!hasRange(code, instructionOffset, 5U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated absolute memory operand");
            }
            if (memory == nullptr) {
                return failure(state, StopReason::memoryAccessViolation,
                               executed, "Memory instruction requires guest memory");
            }
            const auto address = readU32(code, instructionOffset + 1U);
            bool success = false;
            if (opcode == 0xA1U) {
                std::uint32_t value = 0;
                success = memory->read32(address, value);
                if (success) {
                    state.registers[kEax] = value;
                }
            } else {
                success = memory->write32(address, state.registers[kEax]);
            }
            if (!success) {
                return failure(state, StopReason::memoryAccessViolation,
                               executed, "Guest memory read/write was denied");
            }
            state.eip += 5U;
        } else if (opcode >= 0x50U && opcode <= 0x57U) {
            // PUSH r32. Capture old ESP when the source is ESP.
            if (stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "PUSH requires a guest stack");
            }
            const auto registerIndex =
                static_cast<std::size_t>(opcode - 0x50U);
            const auto value = state.registers[registerIndex];
            if (!stack->push32(value)) {
                return failure(state, StopReason::stackFault, executed,
                               "Guest stack overflow");
            }
            state.registers[kEsp] = stack->stackPointer();
            ++state.eip;
        } else if (opcode >= 0x58U && opcode <= 0x5FU) {
            // POP r32, including the architectural POP ESP behavior.
            if (stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "POP requires a guest stack");
            }
            const auto registerIndex =
                static_cast<std::size_t>(opcode - 0x58U);
            if (registerIndex == kEsp) {
                if (!stack->pop32ToStackPointer()) {
                    return failure(state, StopReason::stackFault, executed,
                                   "Guest stack underflow or invalid popped ESP");
                }
                state.registers[kEsp] = stack->stackPointer();
            } else {
                std::uint32_t value = 0;
                if (!stack->pop32(value)) {
                    return failure(state, StopReason::stackFault, executed,
                                   "Guest stack underflow");
                }
                state.registers[registerIndex] = value;
                state.registers[kEsp] = stack->stackPointer();
            }
            ++state.eip;
        } else if (opcode == 0x68U) {
            // PUSH imm32
            if (!hasRange(code, instructionOffset, 5U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated PUSH immediate");
            }
            if (stack == nullptr ||
                !stack->push32(readU32(code, instructionOffset + 1U))) {
                return failure(state, StopReason::stackFault, executed,
                               "Guest stack unavailable or overflowed");
            }
            state.registers[kEsp] = stack->stackPointer();
            state.eip += 5U;
        } else if (opcode == 0x74U || opcode == 0x75U || opcode == 0xEBU) {
            // JZ/JNZ/JMP short rel8
            if (!hasRange(code, instructionOffset, 2U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated short branch");
            }

            const auto rawDisplacement = code[instructionOffset + 1U];
            const auto displacement =
                rawDisplacement < 0x80U
                    ? static_cast<std::int32_t>(rawDisplacement)
                    : static_cast<std::int32_t>(rawDisplacement) - 0x100;
            const bool isZero = (state.eflags & flags::zero) != 0U;
            const bool takeBranch =
                opcode == 0xEBU ||
                (opcode == 0x74U && isZero) ||
                (opcode == 0x75U && !isZero);

            const auto nextOffset =
                static_cast<std::int64_t>(instructionOffset) + 2;
            const auto target = nextOffset + displacement;
            if (takeBranch) {
                if (target < 0 ||
                    target > static_cast<std::int64_t>(code.size()) ||
                    target > static_cast<std::int64_t>(
                                 std::numeric_limits<std::uint32_t>::max())) {
                    return failure(state, StopReason::invalidBranch, executed,
                                   "Branch target is outside the code buffer");
                }
                state.eip = static_cast<std::uint32_t>(target);
            } else {
                state.eip += 2U;
            }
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

} // namespace

ExecutionResult run32(std::span<const std::uint8_t> code,
                      CpuState32 initialState,
                      std::uint64_t instructionLimit) {
    return run32Impl(code, initialState, instructionLimit, nullptr, nullptr);
}

ExecutionResult run32(std::span<const std::uint8_t> code,
                      CpuState32 initialState,
                      Memory32& memory,
                      Stack32& stack,
                      std::uint64_t instructionLimit) {
    return run32Impl(code, initialState, instructionLimit, &memory, &stack);
}

} // namespace wincompat::cpu
