#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <vector>

namespace wincompat::cpu {
namespace {

constexpr std::size_t kEax = static_cast<std::size_t>(Register32::eax);
constexpr std::size_t kEcx = static_cast<std::size_t>(Register32::ecx);
constexpr std::size_t kEdx = static_cast<std::size_t>(Register32::edx);
constexpr std::size_t kEbx = static_cast<std::size_t>(Register32::ebx);
constexpr std::size_t kEsp = static_cast<std::size_t>(Register32::esp);
constexpr std::size_t kEbp = static_cast<std::size_t>(Register32::ebp);
constexpr std::size_t kEsi = static_cast<std::size_t>(Register32::esi);
constexpr std::size_t kEdi = static_cast<std::size_t>(Register32::edi);
constexpr std::uint32_t kArithmeticFlags =
    flags::carry | flags::parity | flags::auxiliaryCarry |
    flags::zero | flags::sign | flags::overflow;

enum class DecodeStatus {
    success,
    truncated,
    invalidAddress
};

struct Operand32 {
    bool isRegister{false};
    std::size_t registerIndex{0};
    std::uint32_t address{0};
};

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

[[nodiscard]] std::int64_t signedDisp32(std::uint32_t value) noexcept {
    if ((value & 0x80000000U) != 0U) {
        return static_cast<std::int64_t>(value) - 0x100000000LL;
    }
    return static_cast<std::int64_t>(value);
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

void updateLogicFlags(CpuState32& state, std::uint32_t result) noexcept {
    state.eflags &= ~kArithmeticFlags;
    state.eflags |= flags::reserved;
    updateCommonFlags(state, result);
}

[[nodiscard]] DecodeStatus decodeModRm(
    std::span<const std::uint8_t> code,
    std::size_t& cursor,
    const CpuState32& state,
    std::size_t& regField,
    Operand32& rmOperand) noexcept {
    if (!hasRange(code, cursor, 1U)) {
        return DecodeStatus::truncated;
    }

    const auto modRm = code[cursor++];
    const auto mod = static_cast<std::uint8_t>(modRm >> 6U);
    regField = static_cast<std::size_t>((modRm >> 3U) & 7U);
    const auto rm = static_cast<std::uint8_t>(modRm & 7U);

    if (mod == 3U) {
        rmOperand.isRegister = true;
        rmOperand.registerIndex = static_cast<std::size_t>(rm);
        return DecodeStatus::success;
    }

    rmOperand.isRegister = false;
    std::int64_t effectiveAddress = 0;
    bool hasBase = true;

    if (rm == 4U) {
        if (!hasRange(code, cursor, 1U)) {
            return DecodeStatus::truncated;
        }
        const auto sib = code[cursor++];
        const auto scale = static_cast<unsigned int>(sib >> 6U);
        const auto index = static_cast<std::size_t>((sib >> 3U) & 7U);
        const auto base = static_cast<std::size_t>(sib & 7U);

        if (!(mod == 0U && base == 5U)) {
            effectiveAddress +=
                static_cast<std::int64_t>(state.registers[base]);
        } else {
            hasBase = false;
        }

        if (index != 4U) {
            const auto scaledIndex =
                static_cast<std::uint64_t>(state.registers[index]) << scale;
            effectiveAddress += static_cast<std::int64_t>(scaledIndex);
        }
    } else if (mod == 0U && rm == 5U) {
        hasBase = false;
    } else {
        effectiveAddress =
            static_cast<std::int64_t>(state.registers[static_cast<std::size_t>(rm)]);
    }

    if (mod == 0U && !hasBase) {
        if (!hasRange(code, cursor, 4U)) {
            return DecodeStatus::truncated;
        }
        const auto displacement = readU32(code, cursor);
        cursor += 4U;
        effectiveAddress += static_cast<std::int64_t>(displacement);
    } else if (mod == 1U) {
        if (!hasRange(code, cursor, 1U)) {
            return DecodeStatus::truncated;
        }
        const auto displacement =
            static_cast<std::int8_t>(code[cursor++]);
        effectiveAddress += static_cast<std::int64_t>(displacement);
    } else if (mod == 2U) {
        if (!hasRange(code, cursor, 4U)) {
            return DecodeStatus::truncated;
        }
        effectiveAddress += signedDisp32(readU32(code, cursor));
        cursor += 4U;
    }

    if (effectiveAddress < 0 ||
        effectiveAddress >
            static_cast<std::int64_t>(std::numeric_limits<std::uint32_t>::max())) {
        return DecodeStatus::invalidAddress;
    }

    rmOperand.address = static_cast<std::uint32_t>(effectiveAddress);
    return DecodeStatus::success;
}

[[nodiscard]] bool readOperand(const Operand32& operand,
                               const CpuState32& state,
                               const Memory32* memory,
                               std::uint32_t& value) noexcept {
    if (operand.isRegister) {
        value = state.registers[operand.registerIndex];
        return true;
    }
    return memory != nullptr && memory->read32(operand.address, value);
}

[[nodiscard]] bool writeOperand(const Operand32& operand,
                                CpuState32& state,
                                Memory32* memory,
                                Stack32* stack,
                                std::uint32_t value) noexcept {
    if (!operand.isRegister) {
        return memory != nullptr && memory->write32(operand.address, value);
    }

    if (operand.registerIndex == kEsp && memory != nullptr) {
        if (stack == nullptr || !stack->setStackPointer(value)) {
            return false;
        }
    }
    state.registers[operand.registerIndex] = value;
    return true;
}

[[nodiscard]] bool conditionIsTrue(std::uint8_t condition,
                                   std::uint32_t eflags) noexcept {
    const bool carry = (eflags & flags::carry) != 0U;
    const bool parity = (eflags & flags::parity) != 0U;
    const bool zero = (eflags & flags::zero) != 0U;
    const bool sign = (eflags & flags::sign) != 0U;
    const bool overflow = (eflags & flags::overflow) != 0U;

    switch (condition & 0x0FU) {
    case 0x0: return overflow;
    case 0x1: return !overflow;
    case 0x2: return carry;
    case 0x3: return !carry;
    case 0x4: return zero;
    case 0x5: return !zero;
    case 0x6: return carry || zero;
    case 0x7: return !carry && !zero;
    case 0x8: return sign;
    case 0x9: return !sign;
    case 0xA: return parity;
    case 0xB: return !parity;
    case 0xC: return sign != overflow;
    case 0xD: return sign == overflow;
    case 0xE: return zero || (sign != overflow);
    case 0xF: return !zero && (sign == overflow);
    default: return false;
    }
}

[[nodiscard]] bool branchTarget(std::size_t instructionEnd,
                                std::int64_t displacement,
                                std::size_t codeSize,
                                std::uint32_t& target) noexcept {
    const auto destination =
        static_cast<std::int64_t>(instructionEnd) + displacement;
    if (destination < 0 ||
        destination > static_cast<std::int64_t>(codeSize) ||
        destination > static_cast<std::int64_t>(
                          std::numeric_limits<std::uint32_t>::max())) {
        return false;
    }
    target = static_cast<std::uint32_t>(destination);
    return true;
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

[[nodiscard]] ExecutionResult memoryFailure(
    CpuState32 state,
    std::uint64_t executed,
    const char* message,
    std::uint32_t instructionAddress,
    std::uint32_t faultAddress,
    MemoryAccessKind32 access,
    bool addressOverflow = false) {
    auto result = failure(
        state, StopReason::memoryAccessViolation, executed, message);
    result.memoryFault = MemoryAccessFault32{
        instructionAddress, faultAddress, access, addressOverflow};
    return result;
}

[[nodiscard]] ExecutionResult run32Impl(
    std::span<const std::uint8_t> code,
    CpuState32 initialState,
    std::uint64_t instructionLimit,
    Memory32* memory,
    Stack32* stack,
    std::uint32_t codeBase,
    bool allowExternalBranches) {
    if (code.size() > std::numeric_limits<std::uint32_t>::max()) {
        return failure(initialState, StopReason::programTooLarge, 0,
                       "Program is too large for the 32-bit instruction pointer");
    }
    const auto codeEnd = static_cast<std::uint64_t>(codeBase) + code.size();
    if (codeEnd > std::numeric_limits<std::uint32_t>::max() ||
        initialState.eip < codeBase ||
        static_cast<std::uint64_t>(initialState.eip) > codeEnd) {
        return failure(initialState, StopReason::invalidState, 0,
                       "Initial EIP or code range is outside the 32-bit address space");
    }
    if ((memory == nullptr) != (stack == nullptr)) {
        return failure(initialState, StopReason::invalidState, 0,
                       "Memory and stack must be provided together");
    }
    if (memory != nullptr) {
        if (!stack->valid() || !stack->usesMemory(*memory)) {
            return failure(initialState, StopReason::invalidState, 0,
                           "Stack must belong to the supplied guest memory");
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
    bool externalCallTransfer = false;
    bool externalBranchTransfer = false;
    const auto setGuestBranchDestination =
        [&state, codeBase, codeEnd, allowExternalBranches,
         &externalBranchTransfer](std::size_t cursor,
                                  std::int32_t displacement) {
            const auto destination =
                static_cast<std::int64_t>(codeBase) +
                static_cast<std::int64_t>(cursor) + displacement;
            if (destination < 0 ||
                destination > std::numeric_limits<std::uint32_t>::max()) {
                return false;
            }
            state.eip = static_cast<std::uint32_t>(destination);
            if (allowExternalBranches &&
                (destination < codeBase ||
                 static_cast<std::uint64_t>(destination) >= codeEnd)) {
                externalBranchTransfer = true;
            }
            return true;
        };

    while (state.eip >= codeBase &&
           static_cast<std::uint64_t>(state.eip) < codeEnd) {
        if (executed >= instructionLimit) {
            return failure(state, StopReason::instructionLimit, executed,
                           "Instruction budget exhausted");
        }

        const auto instructionStart =
            static_cast<std::size_t>(state.eip - codeBase);
        std::size_t cursor = instructionStart;
        bool fsSegmentOverride = false;
        auto opcode = code[cursor++];
        while (opcode == 0x64U) { // FS segment override
            fsSegmentOverride = true;
            if (!hasRange(code, cursor, 1U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated FS segment override");
            }
            opcode = code[cursor++];
        }

        if (opcode == 0x90U) {
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode >= 0xB8U && opcode <= 0xBFU) {
            if (!hasRange(code, cursor, 4U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated MOV immediate");
            }
            const auto registerIndex =
                static_cast<std::size_t>(opcode - 0xB8U);
            const auto immediate = readU32(code, cursor);
            if (memory != nullptr && registerIndex == kEsp &&
                !stack->setStackPointer(immediate)) {
                return failure(state, StopReason::invalidState, executed,
                               "MOV ESP,imm is outside the configured stack");
            }
            state.registers[registerIndex] = immediate;
            cursor += 4U;
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0x05U || opcode == 0x2DU || opcode == 0x3DU) {
            if (!hasRange(code, cursor, 4U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated arithmetic immediate");
            }
            const auto immediate = readU32(code, cursor);
            const auto left = state.registers[kEax];
            const auto difference = static_cast<std::uint32_t>(left - immediate);

            if (opcode == 0x05U) {
                const auto wideSum =
                    static_cast<std::uint64_t>(left) + immediate;
                const auto sum = static_cast<std::uint32_t>(wideSum);
                state.registers[kEax] = sum;
                updateAddFlags(state, left, immediate, sum,
                               (wideSum >> 32U) != 0U);
            } else {
                updateSubFlags(state, left, immediate, difference);
                if (opcode == 0x2DU) {
                    state.registers[kEax] = difference;
                }
            }
            cursor += 4U;
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0xA1U || opcode == 0xA3U) {
            if (!hasRange(code, cursor, 4U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated absolute memory operand");
            }
            if (memory == nullptr) {
                return failure(state, StopReason::memoryAccessViolation,
                               executed, "Memory instruction requires guest memory");
            }
            auto address = readU32(code, cursor);
            if (fsSegmentOverride) {
                const auto segmentedAddress =
                    static_cast<std::uint64_t>(state.fsBase) + address;
                if (segmentedAddress >
                    std::numeric_limits<std::uint32_t>::max()) {
                    return memoryFailure(
                        state, executed, "FS-segmented address overflows 32 bits",
                        state.eip, std::numeric_limits<std::uint32_t>::max(),
                        opcode == 0xA1U ? MemoryAccessKind32::read
                                        : MemoryAccessKind32::write,
                        true);
                }
                address = static_cast<std::uint32_t>(segmentedAddress);
            }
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
                return memoryFailure(
                    state, executed, "Guest memory access was denied",
                    state.eip, address,
                    opcode == 0xA1U ? MemoryAccessKind32::read
                                    : MemoryAccessKind32::write);
            }
            cursor += 4U;
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0x89U || opcode == 0x8BU ||
                   opcode == 0x01U || opcode == 0x03U ||
                   opcode == 0x29U || opcode == 0x2BU ||
                   opcode == 0x39U || opcode == 0x3BU ||
                   opcode == 0x21U || opcode == 0x23U ||
                   opcode == 0x09U || opcode == 0x0BU ||
                   opcode == 0x31U || opcode == 0x33U ||
                   opcode == 0x85U) {
            std::size_t regIndex = 0;
            Operand32 rmOperand{};
            const auto decodeStatus =
                decodeModRm(code, cursor, state, regIndex, rmOperand);
            if (decodeStatus == DecodeStatus::truncated) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated ModRM/SIB operand");
            }
            if (decodeStatus == DecodeStatus::invalidAddress) {
                return memoryFailure(
                    state, executed, "Effective guest address overflows 32 bits",
                    state.eip, std::numeric_limits<std::uint32_t>::max(),
                    MemoryAccessKind32::read, true);
            }
            if (fsSegmentOverride && !rmOperand.isRegister) {
                const auto segmentedAddress =
                    static_cast<std::uint64_t>(state.fsBase) +
                    rmOperand.address;
                if (segmentedAddress >
                    std::numeric_limits<std::uint32_t>::max()) {
                    return memoryFailure(
                        state, executed, "FS-segmented address overflows 32 bits",
                        state.eip, std::numeric_limits<std::uint32_t>::max(),
                        opcode == 0x89U ? MemoryAccessKind32::write
                                        : MemoryAccessKind32::read,
                        true);
                }
                rmOperand.address =
                    static_cast<std::uint32_t>(segmentedAddress);
            }

            const Operand32 regOperand{true, regIndex, 0U};
            const bool isMov = opcode == 0x89U || opcode == 0x8BU;
            const bool isTest = opcode == 0x85U;
            const bool regIsDestination =
                opcode == 0x8BU || opcode == 0x03U || opcode == 0x2BU ||
                opcode == 0x3BU || opcode == 0x23U || opcode == 0x0BU ||
                opcode == 0x33U;

            std::uint32_t left = 0;
            std::uint32_t right = 0;
            const auto& destination = regIsDestination ? regOperand : rmOperand;
            const auto& source = regIsDestination ? rmOperand : regOperand;

            if (isMov) {
                if (opcode == 0x89U) {
                    left = state.registers[regIndex];
                    if (!writeOperand(rmOperand, state, memory, stack, left)) {
                        if (!rmOperand.isRegister) {
                            return memoryFailure(
                                state, executed, "MOV destination was not writable",
                                state.eip, rmOperand.address,
                                MemoryAccessKind32::write);
                        }
                        return failure(state, StopReason::memoryAccessViolation,
                                       executed, "MOV destination was not writable");
                    }
                } else {
                    if (!readOperand(rmOperand, state, memory, right)) {
                        return memoryFailure(
                            state, executed, "MOV source was not readable",
                            state.eip, rmOperand.address,
                            MemoryAccessKind32::read);
                    }
                    if (!writeOperand(regOperand, state, memory, stack, right)) {
                        return failure(state, StopReason::invalidState, executed,
                                       "MOV register destination is outside the machine model");
                    }
                }
            } else {
                if (!readOperand(destination, state, memory, left) ||
                    !readOperand(source, state, memory, right)) {
                    return memoryFailure(
                        state, executed, "ModRM memory operand was not readable",
                        state.eip, rmOperand.address,
                        MemoryAccessKind32::read);
                }

                std::uint32_t result = 0;
                if (opcode == 0x01U || opcode == 0x03U) {
                    const auto wideSum =
                        static_cast<std::uint64_t>(left) + right;
                    result = static_cast<std::uint32_t>(wideSum);
                    updateAddFlags(state, left, right, result,
                                   (wideSum >> 32U) != 0U);
                } else if (opcode == 0x29U || opcode == 0x2BU ||
                           opcode == 0x39U || opcode == 0x3BU) {
                    result = static_cast<std::uint32_t>(left - right);
                    updateSubFlags(state, left, right, result);
                } else if (opcode == 0x21U || opcode == 0x23U ||
                           opcode == 0x85U) {
                    result = left & right;
                    updateLogicFlags(state, result);
                } else if (opcode == 0x09U || opcode == 0x0BU) {
                    result = left | right;
                    updateLogicFlags(state, result);
                } else {
                    result = left ^ right;
                    updateLogicFlags(state, result);
                }

                if (!isTest && opcode != 0x39U && opcode != 0x3BU) {
                    if (!writeOperand(destination, state, memory, stack, result)) {
                        if (!destination.isRegister) {
                            return memoryFailure(
                                state, executed, "ModRM destination was not writable",
                                state.eip, destination.address,
                                MemoryAccessKind32::write);
                        }
                        return failure(state, StopReason::memoryAccessViolation,
                                       executed, "ModRM destination was not writable");
                    }
                }
            }
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode >= 0x50U && opcode <= 0x57U) {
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
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode >= 0x58U && opcode <= 0x5FU) {
            if (stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "POP requires a guest stack");
            }
            const auto registerIndex =
                static_cast<std::size_t>(opcode - 0x58U);
            if (registerIndex == kEsp) {
                if (!stack->pop32ToStackPointer()) {
                    return failure(state, StopReason::stackFault, executed,
                                   "Guest stack underflow or invalid POP ESP value");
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
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0x60U) {
            if (stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "PUSHAD requires a guest stack");
            }
            const auto originalEsp = state.registers[kEsp];
            const std::array<std::size_t, 8U> registers{
                kEax, kEcx, kEdx, kEbx, kEsp, kEbp, kEsi, kEdi
            };
            for (const auto registerIndex : registers) {
                const auto value = registerIndex == kEsp
                    ? originalEsp
                    : state.registers[registerIndex];
                if (!stack->push32(value)) {
                    return failure(state, StopReason::stackFault, executed,
                                   "PUSHAD overflowed the guest stack");
                }
                state.registers[kEsp] = stack->stackPointer();
            }
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0x61U) {
            if (stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "POPAD requires a guest stack");
            }
            const std::array<std::size_t, 8U> registers{
                kEdi, kEsi, kEbp, kEsp, kEbx, kEdx, kEcx, kEax
            };
            for (const auto registerIndex : registers) {
                std::uint32_t value = 0U;
                if (!stack->pop32(value)) {
                    return failure(state, StopReason::stackFault, executed,
                                   "POPAD underflowed the guest stack");
                }
                if (registerIndex != kEsp) {
                    state.registers[registerIndex] = value;
                }
                state.registers[kEsp] = stack->stackPointer();
            }
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0xC9U) {
            if (stack == nullptr ||
                !stack->setStackPointer(state.registers[kEbp])) {
                return failure(state, StopReason::stackFault, executed,
                               "LEAVE frame pointer is outside the guest stack");
            }
            state.registers[kEsp] = stack->stackPointer();
            std::uint32_t savedFramePointer = 0U;
            if (!stack->pop32(savedFramePointer)) {
                return failure(state, StopReason::stackFault, executed,
                               "LEAVE could not restore the saved frame pointer");
            }
            state.registers[kEbp] = savedFramePointer;
            state.registers[kEsp] = stack->stackPointer();
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0x6AU) {
            if (!hasRange(code, cursor, 1U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated PUSH sign-extended immediate");
            }
            if (stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "PUSH requires a guest stack");
            }
            const auto immediate = code[cursor];
            const auto value = (immediate & 0x80U) != 0U
                ? (0xFFFFFF00U | static_cast<std::uint32_t>(immediate))
                : static_cast<std::uint32_t>(immediate);
            if (!stack->push32(value)) {
                return failure(state, StopReason::stackFault, executed,
                               "Guest stack overflow");
            }
            state.registers[kEsp] = stack->stackPointer();
            ++cursor;
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0x68U) {
            if (!hasRange(code, cursor, 4U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated PUSH immediate");
            }
            if (stack == nullptr || !stack->push32(readU32(code, cursor))) {
                return failure(state, StopReason::stackFault, executed,
                               "Guest stack unavailable or overflowed");
            }
            state.registers[kEsp] = stack->stackPointer();
            cursor += 4U;
            state.eip = codeBase + static_cast<std::uint32_t>(cursor);
        } else if (opcode == 0xE8U) {
            if (!hasRange(code, cursor, 4U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated near CALL");
            }
            if (stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "CALL requires a guest stack");
            }
            const auto displacement = signedDisp32(readU32(code, cursor));
            cursor += 4U;
            const auto returnAddress =
                codeBase + static_cast<std::uint32_t>(cursor);
            const auto destination =
                static_cast<std::int64_t>(returnAddress) + displacement;
            if (destination < 0 ||
                destination > std::numeric_limits<std::uint32_t>::max()) {
                return failure(state, StopReason::invalidBranch, executed,
                               "CALL target exceeds the 32-bit address space");
            }
            const auto target = static_cast<std::uint32_t>(destination);
            if (!stack->push32(returnAddress)) {
                return failure(state, StopReason::stackFault, executed,
                               "Guest stack overflow during CALL");
            }
            state.registers[kEsp] = stack->stackPointer();
            state.eip = target;
            const auto target64 = static_cast<std::uint64_t>(target);
            externalCallTransfer = target64 < codeBase || target64 >= codeEnd;
        } else if (opcode == 0xFFU) {
            std::size_t operation = 0U;
            Operand32 operand{};
            const auto decodeStatus =
                decodeModRm(code, cursor, state, operation, operand);
            if (decodeStatus == DecodeStatus::truncated) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated indirect CALL/JMP operand");
            }
            if (decodeStatus == DecodeStatus::invalidAddress) {
                return memoryFailure(
                    state, executed, "Indirect CALL/JMP address overflows 32 bits",
                    state.eip, std::numeric_limits<std::uint32_t>::max(),
                    MemoryAccessKind32::read, true);
            }
            if (fsSegmentOverride && !operand.isRegister) {
                const auto segmentedAddress =
                    static_cast<std::uint64_t>(state.fsBase) +
                    operand.address;
                if (segmentedAddress >
                    std::numeric_limits<std::uint32_t>::max()) {
                    return memoryFailure(
                        state, executed, "FS-segmented indirect target overflows 32 bits",
                        state.eip, std::numeric_limits<std::uint32_t>::max(),
                        MemoryAccessKind32::read, true);
                }
                operand.address =
                    static_cast<std::uint32_t>(segmentedAddress);
            }
            if (operation != 2U && operation != 4U) {
                return failure(state, StopReason::invalidOpcode, executed,
                               "Unsupported FF-group operation");
            }
            if (operation == 2U && stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "Indirect CALL requires a guest stack");
            }
            std::uint32_t target = 0U;
            if (!readOperand(operand, state, memory, target)) {
                return memoryFailure(
                    state, executed, "Indirect CALL/JMP target was not readable",
                    state.eip, operand.address, MemoryAccessKind32::read);
            }
            const auto returnAddress =
                codeBase + static_cast<std::uint32_t>(cursor);
            if (operation == 2U) {
                if (!stack->push32(returnAddress)) {
                    return failure(state, StopReason::stackFault, executed,
                                   "Guest stack overflow during indirect CALL");
                }
                state.registers[kEsp] = stack->stackPointer();
                const auto target64 = static_cast<std::uint64_t>(target);
                externalCallTransfer =
                    target64 < codeBase || target64 >= codeEnd;
            } else {
                const auto target64 = static_cast<std::uint64_t>(target);
                externalBranchTransfer =
                    target64 < codeBase || target64 >= codeEnd;
            }
            state.eip = target;
        } else if (opcode == 0xC3U || opcode == 0xC2U) {
            std::uint16_t stackAdjustment = 0U;
            if (opcode == 0xC2U) {
                if (!hasRange(code, cursor, 2U)) {
                    return failure(state, StopReason::truncatedInstruction,
                                   executed, "Truncated RET immediate");
                }
                stackAdjustment = static_cast<std::uint16_t>(code[cursor]) |
                    static_cast<std::uint16_t>(
                        static_cast<std::uint16_t>(code[cursor + 1U]) << 8U);
                cursor += 2U;
            }
            if (stack == nullptr) {
                return failure(state, StopReason::stackFault, executed,
                               "RET requires a guest stack");
            }
            std::uint32_t returnAddress = 0U;
            if (!stack->pop32(returnAddress)) {
                return failure(state, StopReason::stackFault, executed,
                               "Guest stack underflow during RET");
            }
            const auto adjustedStackPointer =
                static_cast<std::uint64_t>(stack->stackPointer()) +
                stackAdjustment;
            if (adjustedStackPointer >
                    std::numeric_limits<std::uint32_t>::max() ||
                !stack->setStackPointer(
                    static_cast<std::uint32_t>(adjustedStackPointer))) {
                return failure(state, StopReason::stackFault, executed,
                               "RET stack adjustment exceeds the configured stack");
            }
            state.registers[kEsp] = stack->stackPointer();
            state.eip = returnAddress;
        } else if ((opcode >= 0x70U && opcode <= 0x7FU) ||
                   opcode == 0xEBU) {
            if (!hasRange(code, cursor, 1U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated short branch");
            }
            const auto rawDisplacement = code[cursor++];
            const auto displacement = rawDisplacement < 0x80U
                ? static_cast<std::int32_t>(rawDisplacement)
                : static_cast<std::int32_t>(rawDisplacement) - 0x100;
            const bool take =
                opcode == 0xEBU ||
                conditionIsTrue(static_cast<std::uint8_t>(opcode & 0x0FU),
                                state.eflags);
            std::uint32_t target = 0;
            if (take) {
                if (allowExternalBranches) {
                    if (!setGuestBranchDestination(cursor, displacement)) {
                        return failure(state, StopReason::invalidBranch, executed,
                                       "Short branch target exceeds the 32-bit address space");
                    }
                } else {
                    if (!branchTarget(cursor, displacement, code.size(), target)) {
                        return failure(state, StopReason::invalidBranch, executed,
                                       "Short branch target is outside the code buffer");
                    }
                    state.eip = codeBase + target;
                }
            } else {
                state.eip = codeBase + static_cast<std::uint32_t>(cursor);
            }
        } else if (opcode == 0xE9U) {
            if (!hasRange(code, cursor, 4U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated near JMP");
            }
            const auto displacement = signedDisp32(readU32(code, cursor));
            cursor += 4U;
            std::uint32_t target = 0;
            if (allowExternalBranches) {
                if (!setGuestBranchDestination(cursor, displacement)) {
                    return failure(state, StopReason::invalidBranch, executed,
                                   "Near JMP target exceeds the 32-bit address space");
                }
            } else {
                if (!branchTarget(cursor, displacement, code.size(), target)) {
                    return failure(state, StopReason::invalidBranch, executed,
                                   "Near JMP target is outside the code buffer");
                }
                state.eip = codeBase + target;
            }
        } else if (opcode == 0x0FU) {
            if (!hasRange(code, cursor, 1U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated two-byte opcode");
            }
            const auto secondOpcode = code[cursor++];
            if (secondOpcode < 0x80U || secondOpcode > 0x8FU) {
                return failure(state, StopReason::invalidOpcode, executed,
                               "Unsupported two-byte x86 opcode");
            }
            if (!hasRange(code, cursor, 4U)) {
                return failure(state, StopReason::truncatedInstruction,
                               executed, "Truncated near conditional branch");
            }
            const auto displacement = signedDisp32(readU32(code, cursor));
            cursor += 4U;
            if (conditionIsTrue(
                    static_cast<std::uint8_t>(secondOpcode & 0x0FU),
                    state.eflags)) {
                std::uint32_t target = 0;
                if (allowExternalBranches) {
                    if (!setGuestBranchDestination(cursor, displacement)) {
                        return failure(state, StopReason::invalidBranch, executed,
                                       "Near conditional branch target exceeds the 32-bit address space");
                    }
                } else {
                    if (!branchTarget(cursor, displacement, code.size(), target)) {
                        return failure(state, StopReason::invalidBranch, executed,
                                       "Near conditional branch target is outside the code buffer");
                    }
                    state.eip = codeBase + target;
                }
            } else {
                state.eip = codeBase + static_cast<std::uint32_t>(cursor);
            }
        } else {
            return failure(state, StopReason::invalidOpcode, executed,
                           "Unsupported x86 opcode");
        }

        ++executed;
    }

    if (externalCallTransfer) {
        return failure(state, StopReason::externalCall, executed,
                       "Execution reached an external CALL target");
    }
    if (externalBranchTransfer) {
        return failure(state, StopReason::invalidBranch, executed,
                       "Indirect JMP target is outside the code region");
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
    return run32Impl(code, initialState, instructionLimit, nullptr, nullptr, 0U, false);
}

ExecutionResult run32(std::span<const std::uint8_t> code,
                      CpuState32 initialState,
                      Memory32& memory,
                      Stack32& stack,
                      std::uint64_t instructionLimit) {
    return run32Impl(code, initialState, instructionLimit, &memory, &stack, 0U, false);
}

ExecutionResult run32FromMemory(Memory32& memory,
                                 Stack32& stack,
                                 std::uint32_t codeBase,
                                 std::uint32_t codeSize,
                                 CpuState32 initialState,
                                 std::uint64_t instructionLimit) {
    if (codeSize == 0U ||
        static_cast<std::uint64_t>(codeBase) + codeSize >
            std::numeric_limits<std::uint32_t>::max()) {
        return failure(initialState, StopReason::invalidState, 0,
                       "Executable guest code range is invalid");
    }
    if (!memory.canExecute(codeBase, codeSize)) {
        const auto instructionAddress =
            initialState.eip == 0U ? codeBase : initialState.eip;
        return memoryFailure(
            initialState, 0U,
            "Guest instruction fetch requires executable mapped memory",
            instructionAddress, instructionAddress,
            MemoryAccessKind32::execute);
    }
    if (!stack.valid() || !stack.usesMemory(memory)) {
        return failure(initialState, StopReason::invalidState, 0,
                       "Stack must belong to the supplied guest memory");
    }
    if (initialState.eip == 0U) {
        initialState.eip = codeBase;
    }

    try {
        std::vector<std::uint8_t> code(codeSize);
        if (!memory.readExecutableBytes(codeBase, code)) {
            return memoryFailure(
                initialState, 0U,
                "Guest instruction fetch requires executable mapped memory",
                initialState.eip, initialState.eip,
                MemoryAccessKind32::execute);
        }
        return run32Impl(code, initialState, instructionLimit,
                         &memory, &stack, codeBase, true);
    } catch (const std::bad_alloc&) {
        return failure(initialState, StopReason::programTooLarge, 0,
                       "Could not allocate the bounded instruction snapshot");
    }
}

} // namespace wincompat::cpu
