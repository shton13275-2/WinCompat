#include "wincompat/cpu/X64Interpreter.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace wincompat::cpu {
namespace {
#if defined(__SIZEOF_INT128__)
__extension__ typedef unsigned __int128 UInt128;
__extension__ typedef __int128 Int128;
#else
#error "The x64 interpreter requires a compiler with 128-bit integer support"
#endif

constexpr std::uint64_t kArithmeticFlags =
    flags64::carry | flags64::parity | flags64::auxiliaryCarry |
    flags64::zero | flags64::sign | flags64::overflow;

struct Operand {
    bool isRegister{false};
    std::size_t registerNumber{0U};
    std::uint64_t address{0U};
};
struct DecodedModRm {
    std::size_t reg{0U};
    Operand rm{};
    std::size_t next{0U};
};

[[nodiscard]] bool hasRange(std::span<const std::uint8_t> code,
                            std::size_t offset, std::size_t length) noexcept {
    return offset <= code.size() && length <= code.size() - offset;
}
[[nodiscard]] std::uint16_t readU16(std::span<const std::uint8_t> code,
                                    std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(code[offset]) |
        (static_cast<std::uint16_t>(code[offset + 1U]) << 8U));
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
    for (unsigned int i = 0U; i < 8U; ++i)
        value |= static_cast<std::uint64_t>(code[offset + i]) << (i * 8U);
    return value;
}
[[nodiscard]] bool evenParity(std::uint64_t value) noexcept {
    auto byte = static_cast<std::uint8_t>(value & 0xFFU);
    byte ^= static_cast<std::uint8_t>(byte >> 4U);
    byte &= 0x0FU;
    return ((0x9669U >> byte) & 1U) != 0U;
}
[[nodiscard]] std::uint64_t widthMask(std::size_t width) noexcept {
    return width == 8U ? ~0ULL : ((1ULL << (width * 8U)) - 1ULL);
}
void updateWidthLogicFlags(CpuState64& state, std::uint64_t result,
                           std::size_t width) noexcept {
    const auto mask = widthMask(width);
    const auto sign = 1ULL << (width * 8U - 1U);
    result &= mask;
    state.rflags &= ~kArithmeticFlags;
    state.rflags |= flags64::reserved;
    if (result == 0U) state.rflags |= flags64::zero;
    if ((result & sign) != 0U) state.rflags |= flags64::sign;
    if (evenParity(result)) state.rflags |= flags64::parity;
}
void updateWidthAddFlags(CpuState64& state, std::uint64_t left,
                         std::uint64_t right, std::uint64_t result,
                         std::size_t width) noexcept {
    const auto mask = widthMask(width);
    const auto sign = 1ULL << (width * 8U - 1U);
    const auto a = left & mask;
    const auto b = right & mask;
    const auto r = result & mask;
    updateWidthLogicFlags(state, r, width);
    if (width == 8U ? result < a : (left + right) > mask)
        state.rflags |= flags64::carry;
    if (((a ^ b ^ r) & 0x10U) != 0U)
        state.rflags |= flags64::auxiliaryCarry;
    if (((~(a ^ b) & (a ^ r)) & sign) != 0U)
        state.rflags |= flags64::overflow;
}
void updateWidthSubFlags(CpuState64& state, std::uint64_t left,
                         std::uint64_t right, std::uint64_t result,
                         std::size_t width) noexcept {
    const auto mask = widthMask(width);
    const auto sign = 1ULL << (width * 8U - 1U);
    const auto a = left & mask;
    const auto b = right & mask;
    const auto r = result & mask;
    updateWidthLogicFlags(state, r, width);
    if (a < b) state.rflags |= flags64::carry;
    if (((a ^ b ^ r) & 0x10U) != 0U)
        state.rflags |= flags64::auxiliaryCarry;
    if ((((a ^ b) & (a ^ r)) & sign) != 0U)
        state.rflags |= flags64::overflow;
}

void updateWidthAdcFlags(CpuState64& state, std::uint64_t left,
                         std::uint64_t right, std::uint64_t carryIn,
                         std::uint64_t result, std::size_t width) noexcept {
    const auto mask = widthMask(width);
    const auto sign = 1ULL << (width * 8U - 1U);
    const auto a = left & mask;
    const auto b = right & mask;
    const auto r = result & mask;
    updateWidthLogicFlags(state, r, width);
    const auto partial = a + b;
    const bool carryOut = width == 8U
        ? (partial < a || (carryIn != 0U && partial == mask))
        : (partial > mask || (carryIn != 0U && partial == mask));
    if (carryOut) state.rflags |= flags64::carry;
    if (((a ^ b ^ r) & 0x10U) != 0U)
        state.rflags |= flags64::auxiliaryCarry;
    if (((~(a ^ b) & (a ^ r)) & sign) != 0U)
        state.rflags |= flags64::overflow;
}
void updateWidthSbbFlags(CpuState64& state, std::uint64_t left,
                         std::uint64_t right, std::uint64_t borrowIn,
                         std::uint64_t result, std::size_t width) noexcept {
    const auto mask = widthMask(width);
    const auto sign = 1ULL << (width * 8U - 1U);
    const auto a = left & mask;
    const auto b = right & mask;
    const auto r = result & mask;
    updateWidthLogicFlags(state, r, width);
    if (a < b || (borrowIn != 0U && a == b))
        state.rflags |= flags64::carry;
    if (((a ^ b ^ r) & 0x10U) != 0U)
        state.rflags |= flags64::auxiliaryCarry;
    if ((((a ^ b) & (a ^ r)) & sign) != 0U)
        state.rflags |= flags64::overflow;
}

[[nodiscard]] bool conditionMet(std::uint8_t condition,
                                std::uint64_t flags) noexcept {
    const bool cf = (flags & flags64::carry) != 0U;
    const bool pf = (flags & flags64::parity) != 0U;
    const bool zf = (flags & flags64::zero) != 0U;
    const bool sf = (flags & flags64::sign) != 0U;
    const bool of = (flags & flags64::overflow) != 0U;
    switch (condition & 0x0FU) {
    case 0x0U: return of;
    case 0x1U: return !of;
    case 0x2U: return cf;
    case 0x3U: return !cf;
    case 0x4U: return zf;
    case 0x5U: return !zf;
    case 0x6U: return cf || zf;
    case 0x7U: return !cf && !zf;
    case 0x8U: return sf;
    case 0x9U: return !sf;
    case 0xAU: return pf;
    case 0xBU: return !pf;
    case 0xCU: return sf != of;
    case 0xDU: return sf == of;
    case 0xEU: return zf || (sf != of);
    case 0xFU: return !zf && (sf == of);
    default: return false;
    }
}

[[nodiscard]] bool relativeTarget(std::size_t next,
                                  std::int64_t displacement,
                                  std::uint64_t codeBase,
                                  std::uint64_t& target) noexcept {
    const auto nextAddress =
        codeBase + static_cast<std::uint64_t>(next);
    if (displacement >= 0) {
        const auto positive = static_cast<std::uint64_t>(displacement);
        if (positive >
            std::numeric_limits<std::uint64_t>::max() - nextAddress) {
            return false;
        }
        target = nextAddress + positive;
        return true;
    }
    const auto magnitude =
        static_cast<std::uint64_t>(-(displacement + 1)) + 1U;
    if (magnitude > nextAddress) {
        return false;
    }
    target = nextAddress - magnitude;
    return true;
}

[[nodiscard]] bool isInCodeRange(std::uint64_t address,
                                 std::uint64_t codeBase,
                                 std::uint64_t codeSize) noexcept {
    if (codeBase == 0U) {
        // Preserve the span-based interpreter's historical one-past-end behavior.
        return address <= codeSize;
    }
    return address >= codeBase && address - codeBase < codeSize;
}

[[nodiscard]] bool decodeModRm(std::span<const std::uint8_t> code,
                               std::size_t cursor, std::uint8_t rex,
                               const CpuState64& state,
                               std::uint64_t codeBase,
                               DecodedModRm& decoded, std::string& error) {
    if (!hasRange(code, cursor, 1U)) {
        error = "Truncated ModRM byte";
        return false;
    }
    const auto modrm = code[cursor++];
    const auto mod = static_cast<std::uint8_t>(modrm >> 6U);
    const auto rawReg = static_cast<std::uint8_t>((modrm >> 3U) & 7U);
    const auto rawRm = static_cast<std::uint8_t>(modrm & 7U);
    decoded.reg = static_cast<std::size_t>(rawReg) +
                  (((rex & 0x04U) != 0U) ? 8U : 0U);
    if (mod == 3U) {
        decoded.rm = Operand{true, static_cast<std::size_t>(rawRm) +
            (((rex & 0x01U) != 0U) ? 8U : 0U), 0U};
        decoded.next = cursor;
        return true;
    }

    std::uint64_t address = 0U;
    std::int64_t displacement = 0;
    bool ripRelative = false;
    if (rawRm == 4U) {
        if (!hasRange(code, cursor, 1U)) {
            error = "Truncated SIB byte";
            return false;
        }
        const auto sib = code[cursor++];
        const auto scale = static_cast<unsigned int>(sib >> 6U);
        const auto rawIndex = static_cast<std::uint8_t>((sib >> 3U) & 7U);
        const auto rawBase = static_cast<std::uint8_t>(sib & 7U);
        if (rawIndex != 4U || (rex & 0x02U) != 0U) {
            const auto index = static_cast<std::size_t>(rawIndex) +
                (((rex & 0x02U) != 0U) ? 8U : 0U);
            address += state.registers[index] << scale;
        }
        if (mod == 0U && rawBase == 5U) {
            if (!hasRange(code, cursor, 4U)) {
                error = "Truncated SIB no-base displacement";
                return false;
            }
            displacement = static_cast<std::int32_t>(readU32(code, cursor));
            cursor += 4U;
        } else {
            const auto base = static_cast<std::size_t>(rawBase) +
                (((rex & 0x01U) != 0U) ? 8U : 0U);
            address += state.registers[base];
        }
    } else if (mod == 0U && rawRm == 5U) {
        ripRelative = true;
        if (!hasRange(code, cursor, 4U)) {
            error = "Truncated RIP-relative displacement";
            return false;
        }
        displacement = static_cast<std::int32_t>(readU32(code, cursor));
        cursor += 4U;
    } else {
        const auto base = static_cast<std::size_t>(rawRm) +
            (((rex & 0x01U) != 0U) ? 8U : 0U);
        address = state.registers[base];
    }
    if (mod == 1U) {
        if (!hasRange(code, cursor, 1U)) {
            error = "Truncated 8-bit displacement";
            return false;
        }
        displacement += static_cast<std::int8_t>(code[cursor++]);
    } else if (mod == 2U) {
        if (!hasRange(code, cursor, 4U)) {
            error = "Truncated 32-bit displacement";
            return false;
        }
        displacement += static_cast<std::int32_t>(readU32(code, cursor));
        cursor += 4U;
    }
    if (ripRelative) address = codeBase + static_cast<std::uint64_t>(cursor);
    decoded.rm = Operand{false, 0U,
        address + static_cast<std::uint64_t>(displacement)};
    decoded.next = cursor;
    return true;
}

[[nodiscard]] bool readOperand(const Operand& operand, const CpuState64& state,
                               Memory64* memory, std::uint64_t& value) noexcept {
    if (operand.isRegister) {
        value = state.registers[operand.registerNumber];
        return true;
    }
    return memory != nullptr && memory->read64(operand.address, value);
}

[[nodiscard]] bool readOperandWidth(const Operand& operand,
                                    const CpuState64& state,
                                    Memory64* memory, std::size_t width,
                                    bool hasRex, std::uint64_t& value) noexcept {
    value = 0U;
    if (operand.isRegister) {
        auto reg = operand.registerNumber;
        unsigned int shift = 0U;
        if (width == 1U && !hasRex && reg >= 4U && reg <= 7U) {
            reg -= 4U;
            shift = 8U;
        }
        value = state.registers[reg] >> shift;
        if (width == 1U) value &= 0xFFU;
        else if (width == 2U) value &= 0xFFFFU;
        else if (width == 4U) value &= 0xFFFFFFFFU;
        return true;
    }
    if (memory == nullptr ||
        (width != 1U && width != 2U && width != 4U && width != 8U))
        return false;
    std::uint8_t bytes[8]{};
    if (!memory->readBytes(operand.address,
                           std::span<std::uint8_t>(bytes, width)))
        return false;
    for (std::size_t i = 0U; i < width; ++i)
        value |= static_cast<std::uint64_t>(bytes[i]) << (i * 8U);
    return true;
}

void writeGprWidth(CpuState64& state, std::size_t reg,
                   std::uint64_t value, bool is64Bit) noexcept {
    state.registers[reg] = is64Bit
        ? value
        : static_cast<std::uint64_t>(static_cast<std::uint32_t>(value));
}

[[nodiscard]] bool writeOperandWidth(const Operand& operand, CpuState64& state,
                                    Memory64* memory, std::size_t width,
                                    bool hasRex, std::uint64_t value) noexcept {
    if (operand.isRegister) {
        auto reg = operand.registerNumber;
        unsigned int shift = 0U;
        if (width == 1U && !hasRex && reg >= 4U && reg <= 7U) {
            reg -= 4U;
            shift = 8U;
        }
        if (width == 1U) {
            const auto mask = static_cast<std::uint64_t>(0xFFU) << shift;
            state.registers[reg] =
                (state.registers[reg] & ~mask) |
                ((value & 0xFFU) << shift);
        } else if (width == 2U) {
            state.registers[reg] = (state.registers[reg] & ~0xFFFFULL) |
                                   (value & 0xFFFFU);
        } else if (width == 4U) {
            state.registers[reg] = static_cast<std::uint32_t>(value);
        } else if (width == 8U) {
            state.registers[reg] = value;
        } else {
            return false;
        }
        return true;
    }
    if (memory == nullptr ||
        (width != 1U && width != 2U && width != 4U && width != 8U))
        return false;
    std::uint8_t bytes[8]{};
    for (std::size_t i = 0U; i < width; ++i)
        bytes[i] = static_cast<std::uint8_t>(value >> (i * 8U));
    return memory->writeBytes(operand.address,
                              std::span<const std::uint8_t>(bytes, width));
}
[[nodiscard]] bool readXmmOperand(
    const Operand& operand, const CpuState64& state, Memory64* memory,
    std::array<std::uint8_t, 16U>& value) noexcept {
    if (operand.isRegister) {
        if (operand.registerNumber >= state.xmmRegisters.size()) return false;
        value = state.xmmRegisters[operand.registerNumber];
        return true;
    }
    return memory != nullptr &&
        memory->readBytes(operand.address, std::span<std::uint8_t>(value));
}

[[nodiscard]] bool writeXmmOperand(
    const Operand& operand, CpuState64& state, Memory64* memory,
    const std::array<std::uint8_t, 16U>& value) noexcept {
    if (operand.isRegister) {
        if (operand.registerNumber >= state.xmmRegisters.size()) return false;
        state.xmmRegisters[operand.registerNumber] = value;
        return true;
    }
    return memory != nullptr &&
        memory->writeBytes(operand.address,
                           std::span<const std::uint8_t>(value));
}

[[nodiscard]] ExecutionResult64 failure(CpuState64 state, StopReason64 reason,
                                        std::uint64_t executed,
                                        const std::string& message) {
    return ExecutionResult64{state, reason, executed, message};
}

ExecutionResult64 execute(std::span<const std::uint8_t> code, Memory64* memory,
                          CpuState64 initialState,
                          std::uint64_t instructionLimit,
                          std::uint64_t codeBase) {
    const auto codeSize = static_cast<std::uint64_t>(code.size());
    if (codeSize > std::numeric_limits<std::uint64_t>::max() - codeBase) {
        return failure(initialState, StopReason64::invalidState, 0U,
                       "Code region address range overflows");
    }
    const auto codeEnd = codeBase + codeSize;
    if (initialState.rip < codeBase || initialState.rip > codeEnd) {
        return failure(initialState, StopReason64::invalidState, 0U,
                       "Initial RIP is outside the code region");
    }
    auto state = initialState;
    state.rflags |= flags64::reserved;
    std::uint64_t executed = 0U;
    while (state.rip < codeEnd) {
        if (executed >= instructionLimit)
            return failure(state, StopReason64::instructionLimit, executed,
                           "Instruction budget exhausted");
        auto cursor = static_cast<std::size_t>(state.rip - codeBase);
        const auto instructionStart = cursor;
        bool hasRex = false;
        std::uint8_t rex = 0U;
        bool operandSize16 = false;
        std::uint8_t mandatoryPrefix = 0U;
        while (hasRange(code, cursor, 1U)) {
            const auto prefix = code[cursor];
            if (prefix == 0x66U || prefix == 0xF2U || prefix == 0xF3U) {
                if (prefix == 0x66U) operandSize16 = true;
                mandatoryPrefix = prefix;
                // A legacy prefix after REX makes that earlier REX ineffective.
                hasRex = false;
                rex = 0U;
                ++cursor;
            } else if (prefix >= 0x40U && prefix <= 0x4FU) {
                hasRex = true;
                rex = prefix;
                ++cursor;
            } else {
                break;
            }
        }
        if (!hasRange(code, cursor, 1U))
            return failure(state, StopReason64::truncatedInstruction,
                           executed, "Truncated x64 instruction prefix");
        const auto opcode = code[cursor++];
        if (opcode == 0xAAU || opcode == 0xABU) {
            // STOSB/STOSD/STOSW/STOSQ: store the accumulator at [RDI],
            // optionally repeating while RCX is non-zero.
            const std::size_t width = opcode == 0xAAU ? 1U
                : (hasRex && (rex & 0x08U) != 0U
                    ? 8U : (operandSize16 ? 2U : 4U));
            const bool repeat = mandatoryPrefix == 0xF2U ||
                                mandatoryPrefix == 0xF3U;
            const std::uint64_t count = repeat
                ? state.registers[registerIndex(Register64::rcx)] : 1U;
            const std::uint64_t maxIterations = std::min<std::uint64_t>(
                count, 1000000U);
            if (count > maxIterations)
                return failure(state, StopReason64::instructionLimit, executed,
                               "REP STOS iteration limit exceeded");
            if (memory == nullptr && count != 0U)
                return failure(state, StopReason64::memoryFault, executed,
                               "STOS requires guest memory");
            const auto accumulator =
                state.registers[registerIndex(Register64::rax)];
            const bool decrement =
                (state.rflags & flags64::direction) != 0U;
            auto destination = state.registers[registerIndex(Register64::rdi)];
            std::array<std::uint8_t, 8U> value{};
            for (std::size_t index = 0U; index < width; ++index)
                value[index] = static_cast<std::uint8_t>(
                    (accumulator >> (index * 8U)) & 0xFFU);
            for (std::uint64_t index = 0U; index < count; ++index) {
                if (!memory->writeBytes(destination,
                        std::span<const std::uint8_t>(value.data(), width)))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "STOS destination is unmapped or not writable");
                destination = decrement
                    ? destination - static_cast<std::uint64_t>(width)
                    : destination + static_cast<std::uint64_t>(width);
                state.registers[registerIndex(Register64::rdi)] = destination;
                if (repeat)
                    state.registers[registerIndex(Register64::rcx)] =
                        count - index - 1U;
            }
            state.rip = codeBase + static_cast<std::uint64_t>(cursor);
        } else if (opcode == 0x0FU) {
            if (!hasRange(code, cursor, 1U))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated two-byte x64 opcode");
            const auto secondOpcode = code[cursor++];
            if (secondOpcode == 0x1FU) {
                // Multi-byte NOP (0F 1F /0), commonly emitted by x86-64
                // toolchains for instruction alignment.
                DecodedModRm decoded{};
                std::string decodeError;
                if (!decodeModRm(code, cursor, rex, state, codeBase,
                                 decoded, decodeError))
                    return failure(state, StopReason64::truncatedInstruction,
                                   executed, decodeError);
                if ((decoded.reg & 7U) != 0U)
                    return failure(state, StopReason64::invalidOpcode, executed,
                                   "Invalid multi-byte NOP ModRM extension");
                state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
            } else if (secondOpcode == 0x1EU &&
                       mandatoryPrefix == 0xF3U &&
                       hasRange(code, cursor, 1U) &&
                       code[cursor] == 0xFAU) {
                // ENDBR64 is a control-flow landing-pad marker; it has no
                // architectural effect when CET enforcement is not emulated.
                ++cursor;
                state.rip = codeBase + static_cast<std::uint64_t>(cursor);
            } else if (secondOpcode >= 0x90U && secondOpcode <= 0x9FU) {
                // SETcc r/m8. The condition uses the same flag predicates as
                // conditional branches and CMOVcc.
                DecodedModRm decoded{};
                std::string decodeError;
                if (!decodeModRm(code, cursor, rex, state, codeBase,
                                 decoded, decodeError))
                    return failure(state, StopReason64::truncatedInstruction,
                                   executed, decodeError);
                const auto value = conditionMet(
                    static_cast<std::uint8_t>(secondOpcode & 0x0FU),
                    state.rflags) ? 1U : 0U;
                if (!writeOperandWidth(decoded.rm, state, memory, 1U,
                                       hasRex, value))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "SETcc destination is unmapped or not writable");
                state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
            } else if (secondOpcode == 0xA3U) {
                // BT r/m64, r64. The bit index is signed for memory bit
                // strings; register operands use the low six index bits.
                DecodedModRm decoded{};
                std::string decodeError;
                if (!decodeModRm(code, cursor, rex, state, codeBase,
                                 decoded, decodeError))
                    return failure(state, StopReason64::truncatedInstruction,
                                   executed, decodeError);
                const auto bitIndex = static_cast<std::int64_t>(
                    state.registers[decoded.reg]);
                std::uint64_t value = 0U;
                if (decoded.rm.isRegister) {
                    value = state.registers[decoded.rm.registerNumber];
                } else {
                    auto address = decoded.rm.address;
                    auto wordOffset = bitIndex / 64;
                    if (bitIndex < 0 && (bitIndex % 64) != 0) --wordOffset;
                    if (wordOffset > 0) {
                        const auto delta = static_cast<std::uint64_t>(wordOffset) * 8U;
                        if (delta > std::numeric_limits<std::uint64_t>::max() - address)
                            return failure(state, StopReason64::memoryFault,
                                           executed, "BT memory bit address overflows");
                        address += delta;
                    } else if (wordOffset < 0) {
                        const auto delta = static_cast<std::uint64_t>(-(wordOffset + 1)) * 8U + 8U;
                        if (delta > address)
                            return failure(state, StopReason64::memoryFault,
                                           executed, "BT memory bit address underflows");
                        address -= delta;
                    }
                    if (memory == nullptr || !memory->read64(address, value))
                        return failure(state, StopReason64::memoryFault, executed,
                                       "BT memory operand is unmapped or unreadable");
                }
                const auto bit = static_cast<unsigned int>(
                    static_cast<std::uint64_t>(bitIndex) & 63U);
                state.rflags &= ~flags64::carry;
                if (((value >> bit) & 1U) != 0U)
                    state.rflags |= flags64::carry;
                state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
            } else if (secondOpcode >= 0x40U && secondOpcode <= 0x4FU) {
                // CMOVcc r16/r32/r64, r/m16/r/m32/r/m64.
                DecodedModRm decoded{};
                std::string decodeError;
                if (!decodeModRm(code, cursor, rex, state, codeBase,
                                 decoded, decodeError))
                    return failure(state, StopReason64::truncatedInstruction,
                                   executed, decodeError);
                const std::size_t width = hasRex && (rex & 0x08U) != 0U
                    ? 8U : (operandSize16 ? 2U : 4U);
                std::uint64_t source = 0U;
                if (!readOperandWidth(decoded.rm, state, memory, width,
                                      hasRex, source))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "CMOVcc source is unmapped or unreadable");
                const bool shouldMove = conditionMet(
                    static_cast<std::uint8_t>(secondOpcode & 0x0FU),
                    state.rflags);
                if (shouldMove) {
                    if (width == 2U) {
                        state.registers[decoded.reg] =
                            (state.registers[decoded.reg] & ~0xFFFFULL) |
                            (source & 0xFFFFU);
                    } else {
                        writeGprWidth(state, decoded.reg, source, width == 8U);
                    }
                }
                state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
            } else {
            const bool vectorMoveLoad =
                secondOpcode == 0x10U || secondOpcode == 0x28U ||
                secondOpcode == 0x6FU;
            const bool vectorMoveStore =
                secondOpcode == 0x11U || secondOpcode == 0x29U ||
                secondOpcode == 0x7FU;
            const bool vectorXor =
                secondOpcode == 0x57U || secondOpcode == 0xEFU;
            if (vectorMoveLoad || vectorMoveStore) {
                const bool alignedMove = secondOpcode == 0x28U ||
                    secondOpcode == 0x29U ||
                    ((secondOpcode == 0x6FU || secondOpcode == 0x7FU) &&
                     mandatoryPrefix == 0x66U);
                const bool validEncoding =
                    (secondOpcode == 0x10U || secondOpcode == 0x11U ||
                     secondOpcode == 0x28U || secondOpcode == 0x29U)
                        ? (mandatoryPrefix == 0U || mandatoryPrefix == 0x66U)
                        : (mandatoryPrefix == 0x66U || mandatoryPrefix == 0xF3U);
                if (!validEncoding)
                    return failure(state, StopReason64::invalidOpcode, executed,
                                   "Unsupported SSE move prefix combination");
                DecodedModRm decoded{};
                std::string decodeError;
                if (!decodeModRm(code, cursor, rex, state, codeBase,
                                 decoded, decodeError))
                    return failure(state, StopReason64::truncatedInstruction,
                                   executed, decodeError);
                if (alignedMove && !decoded.rm.isRegister &&
                    (decoded.rm.address & 0x0FULL) != 0U)
                    return failure(state, StopReason64::memoryFault, executed,
                                   "Aligned SSE move uses an unaligned memory operand");
                std::array<std::uint8_t, 16U> value{};
                if (vectorMoveLoad) {
                    if (!readXmmOperand(decoded.rm, state, memory, value))
                        return failure(state, StopReason64::memoryFault, executed,
                                       "SSE move source is unmapped or unreadable");
                    state.xmmRegisters[decoded.reg] = value;
                } else {
                    value = state.xmmRegisters[decoded.reg];
                    if (!writeXmmOperand(decoded.rm, state, memory, value))
                        return failure(state, StopReason64::memoryFault, executed,
                                       "SSE move destination is unmapped or not writable");
                }
                state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
            } else if (vectorXor) {
                const bool validEncoding =
                    (secondOpcode == 0x57U &&
                     (mandatoryPrefix == 0U || mandatoryPrefix == 0x66U)) ||
                    (secondOpcode == 0xEFU && mandatoryPrefix == 0x66U);
                if (!validEncoding)
                    return failure(state, StopReason64::invalidOpcode, executed,
                                   "Unsupported SSE XOR prefix combination");
                DecodedModRm decoded{};
                std::string decodeError;
                if (!decodeModRm(code, cursor, rex, state, codeBase,
                                 decoded, decodeError))
                    return failure(state, StopReason64::truncatedInstruction,
                                   executed, decodeError);
                std::array<std::uint8_t, 16U> source{};
                if (!readXmmOperand(decoded.rm, state, memory, source))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "SSE XOR source is unmapped or unreadable");
                for (std::size_t index = 0U; index < source.size(); ++index)
                    state.xmmRegisters[decoded.reg][index] ^= source[index];
                state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
            } else if (secondOpcode >= 0x80U && secondOpcode <= 0x8FU) {
                if (!hasRange(code, cursor, 4U))
                    return failure(state, StopReason64::truncatedInstruction,
                                   executed, "Truncated near conditional branch");
                const auto displacement =
                    static_cast<std::int32_t>(readU32(code, cursor));
                cursor += 4U;
                const auto next = cursor;
                if (conditionMet(static_cast<std::uint8_t>(secondOpcode & 0x0FU),
                                 state.rflags)) {
                    std::uint64_t target = 0U;
                    if (!relativeTarget(next, displacement, codeBase, target))
                        return failure(state, StopReason64::invalidBranchTarget,
                                       executed, "Near conditional branch address overflows");
                    if (!isInCodeRange(target, codeBase, codeSize)) {
                        if (codeBase == 0U)
                            return failure(state, StopReason64::invalidBranchTarget,
                                           executed, "Near conditional branch target is outside code");
                        state.rip = target;
                        return failure(state, StopReason64::externalBranch,
                                       executed + 1U, "Near conditional branch leaves the current code region");
                    }
                    state.rip = target;
                } else {
                    state.rip = codeBase + static_cast<std::uint64_t>(next);
                }
            } else if (secondOpcode == 0xB6U || secondOpcode == 0xB7U ||
                       secondOpcode == 0xBEU || secondOpcode == 0xBFU) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            const std::size_t sourceWidth =
                (secondOpcode == 0xB6U || secondOpcode == 0xBEU) ? 1U : 2U;
            std::uint64_t source = 0U;
            if (!readOperandWidth(decoded.rm, state, memory, sourceWidth,
                                  hasRex, source))
                return failure(state, StopReason64::memoryFault, executed,
                               "MOVZX/MOVSX source is unmapped or unreadable");
            const bool isSigned = secondOpcode == 0xBEU || secondOpcode == 0xBFU;
            const bool destination64 = hasRex && (rex & 0x08U) != 0U;
            std::uint64_t result = source;
            if (isSigned) {
                if (sourceWidth == 1U)
                    result = static_cast<std::uint64_t>(
                        static_cast<std::int64_t>(static_cast<std::int8_t>(source)));
                else
                    result = static_cast<std::uint64_t>(
                        static_cast<std::int64_t>(static_cast<std::int16_t>(source)));
            }
            writeGprWidth(state, decoded.reg, result, destination64);
            state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
            } else {
                {
                    // Preserve the exact unsupported encoding so GUI callback
                    // diagnostics can identify the missing instruction.
                    std::string diagnostic = "Unsupported two-byte x64 opcode (bytes:";
                    constexpr char hexDigits[] = "0123456789ABCDEF";
                    for (auto index = instructionStart;
                         index < code.size() && index - instructionStart < 8U;
                         ++index) {
                        const auto value = code[index];
                        diagnostic += " ";
                        diagnostic += hexDigits[(value >> 4U) & 0x0FU];
                        diagnostic += hexDigits[value & 0x0FU];
                    }
                    diagnostic += ")";
                    return failure(state, StopReason64::invalidOpcode,
                                   executed, diagnostic);
                }
            }
            }
        } else if (opcode == 0x63U) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            std::uint64_t source = 0U;
            if (!readOperandWidth(decoded.rm, state, memory, 4U,
                                  hasRex, source))
                return failure(state, StopReason64::memoryFault, executed,
                               "MOVSXD source is unmapped or unreadable");
            const bool destination64 = hasRex && (rex & 0x08U) != 0U;
            const auto result = destination64
                ? static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(static_cast<std::int32_t>(source)))
                : source;
            // Without REX.W, the r32 destination receives the low 32 bits;
            // the architectural 32-bit write also clears the upper half.
            writeGprWidth(state, decoded.reg, result, destination64);
            state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
        } else if (opcode == 0x98U) {
            // CBW/CWDE/CDQE: sign-extend AL/AX/EAX into AX/EAX/RAX.
            const auto raxIndex = registerIndex(Register64::rax);
            if (hasRex && (rex & 0x08U) != 0U) {
                state.registers[raxIndex] = static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(
                        static_cast<std::int32_t>(state.registers[raxIndex])));
            } else if (operandSize16) {
                const auto low = static_cast<std::uint16_t>(
                    static_cast<std::int16_t>(
                        static_cast<std::int8_t>(state.registers[raxIndex] & 0xffU)));
                state.registers[raxIndex] =
                    (state.registers[raxIndex] & ~0xffffULL) | low;
            } else {
                writeGprWidth(state, raxIndex,
                    static_cast<std::uint32_t>(
                        static_cast<std::int32_t>(
                            static_cast<std::int16_t>(state.registers[raxIndex] & 0xffffU))),
                    false);
            }
            state.rip = codeBase + static_cast<std::uint64_t>(cursor);
        } else if (opcode == 0x99U) {
            // CWD/CDQ/CQO: sign-extend AX/EAX/RAX into DX:AX/EDX:EAX/RDX:RAX.
            const auto raxIndex = registerIndex(Register64::rax);
            const auto rdxIndex = registerIndex(Register64::rdx);
            if (hasRex && (rex & 0x08U) != 0U) {
                state.registers[rdxIndex] =
                    (state.registers[raxIndex] >> 63U) != 0U
                    ? ~0ULL : 0U;
            } else if (operandSize16) {
                state.registers[rdxIndex] =
                    (state.registers[rdxIndex] & ~0xffffULL) |
                    (((state.registers[raxIndex] & 0x8000U) != 0U)
                        ? 0xffffU : 0U);
            } else {
                writeGprWidth(state, rdxIndex,
                    ((state.registers[raxIndex] & 0x80000000ULL) != 0U)
                        ? 0xffffffffU : 0U, false);
            }
            state.rip = codeBase + static_cast<std::uint64_t>(cursor);
        } else if (opcode == 0xFFU) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            const auto operation = decoded.reg & 7U;
            if (operation == 0U || operation == 1U) {
                const std::size_t width = hasRex && (rex & 0x08U) != 0U
                    ? 8U : (operandSize16 ? 2U : 4U);
                std::uint64_t value = 0U;
                if (!readOperandWidth(decoded.rm, state, memory, width,
                                      hasRex, value))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "INC/DEC operand is unmapped or unreadable");
                const auto mask = widthMask(width);
                const auto left = value & mask;
                const auto oldCarry = state.rflags & flags64::carry;
                const auto result = operation == 0U
                    ? (left + 1U) & mask : (left - 1U) & mask;
                if (operation == 0U)
                    updateWidthAddFlags(state, left, 1U, left + 1U, width);
                else
                    updateWidthSubFlags(state, left, 1U, result, width);
                state.rflags = (state.rflags & ~flags64::carry) | oldCarry;
                if (!writeOperandWidth(decoded.rm, state, memory, width,
                                       hasRex, result))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "INC/DEC destination is not writable");
                state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
            } else if (operation == 2U || operation == 4U) {
                std::uint64_t target = 0U;
                if (!readOperand(decoded.rm, state, memory, target))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "Indirect branch target is unmapped or unreadable");
                const bool targetInCode =
                    isInCodeRange(target, codeBase, codeSize);
                if (!targetInCode && codeBase == 0U)
                    return failure(state, StopReason64::invalidBranchTarget, executed,
                                   "Indirect branch target is outside the code buffer");
                if (operation == 2U) {
                    const auto stackPointer = registerIndex(Register64::rsp);
                    if (state.registers[stackPointer] < 8U)
                        return failure(state, StopReason64::memoryFault, executed,
                                       "Indirect CALL would underflow the guest stack pointer");
                    const auto newStackPointer = state.registers[stackPointer] - 8U;
                    if (memory == nullptr ||
                        !memory->write64(newStackPointer,
                                         codeBase + static_cast<std::uint64_t>(decoded.next)))
                        return failure(state, StopReason64::memoryFault, executed,
                                       "Indirect CALL return address slot is unmapped or not writable");
                    state.registers[stackPointer] = newStackPointer;
                    state.rip = target;
                    if (!targetInCode)
                        return failure(state, StopReason64::externalCall,
                                       executed + 1U, "Indirect CALL leaves the current code region");
                } else {
                    state.rip = target;
                    if (!targetInCode)
                        return failure(state, StopReason64::externalBranch,
                                       executed + 1U, "Indirect JMP leaves the current code region");
                }
            } else {
                return failure(state, StopReason64::invalidOpcode, executed,
                               "Unsupported FF-group x64 operation");
            }
        } else if (!hasRex && opcode == 0xE8U) {
            if (!hasRange(code, cursor, 4U))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated relative CALL displacement");
            const auto displacement =
                static_cast<std::int32_t>(readU32(code, cursor));
            const auto returnAddress = cursor + 4U;
            std::uint64_t target = 0U;
            if (!relativeTarget(returnAddress, displacement, codeBase, target))
                return failure(state, StopReason64::invalidBranchTarget,
                               executed, "Relative CALL target address overflows");
            const bool targetInCode =
                isInCodeRange(target, codeBase, codeSize);
            if (!targetInCode && codeBase == 0U)
                return failure(state, StopReason64::invalidBranchTarget,
                               executed, "Relative CALL target is outside the code buffer");
            const auto stackPointer = registerIndex(Register64::rsp);
            if (state.registers[stackPointer] < 8U)
                return failure(state, StopReason64::memoryFault, executed,
                               "CALL would underflow the guest stack pointer");
            const auto newStackPointer = state.registers[stackPointer] - 8U;
            if (memory == nullptr ||
                !memory->write64(newStackPointer, codeBase + returnAddress))
                return failure(state, StopReason64::memoryFault, executed,
                               "CALL return address stack slot is unmapped or not writable");
            state.registers[stackPointer] = newStackPointer;
            state.rip = target;
            if (!targetInCode)
                return failure(state, StopReason64::externalCall,
                               executed + 1U, "Relative CALL leaves the current code region");
        } else if (!hasRex && opcode == 0xC3U) {
            const auto stackPointer = registerIndex(Register64::rsp);
            if (state.registers[stackPointer] >
                std::numeric_limits<std::uint64_t>::max() - 8U)
                return failure(state, StopReason64::memoryFault, executed,
                               "RET would overflow the guest stack pointer");
            std::uint64_t returnAddress = 0U;
            if (memory == nullptr ||
                !memory->read64(state.registers[stackPointer], returnAddress))
                return failure(state, StopReason64::memoryFault, executed,
                               "RET return address is unmapped or not readable");
            const bool targetInCode =
                isInCodeRange(returnAddress, codeBase, codeSize);
            if (!targetInCode && codeBase == 0U)
                return failure(state, StopReason64::invalidBranchTarget, executed,
                               "RET target is outside the code buffer");
            state.registers[stackPointer] += 8U;
            state.rip = returnAddress;
            if (!targetInCode)
                return failure(state, StopReason64::externalReturn,
                               executed + 1U, "RET leaves the current code region");
        } else if (!hasRex && opcode >= 0x50U && opcode <= 0x5FU) {
            const bool isPop = opcode >= 0x58U;
            const auto rawRegister = static_cast<std::size_t>(
                isPop ? opcode - 0x58U : opcode - 0x50U);
            const auto reg = rawRegister;
            const auto stackPointer = registerIndex(Register64::rsp);
            if (!isPop) {
                if (state.registers[stackPointer] < 8U)
                    return failure(state, StopReason64::memoryFault, executed,
                                   "PUSH would underflow the guest stack pointer");
                const auto newStackPointer = state.registers[stackPointer] - 8U;
                const auto value = state.registers[reg];
                if (memory == nullptr ||
                    !memory->write64(newStackPointer, value))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "PUSH stack destination is unmapped or not writable");
                state.registers[stackPointer] = newStackPointer;
            } else {
                if (state.registers[stackPointer] >
                    std::numeric_limits<std::uint64_t>::max() - 8U)
                    return failure(state, StopReason64::memoryFault, executed,
                                   "POP would overflow the guest stack pointer");
                const auto oldStackPointer = state.registers[stackPointer];
                std::uint64_t value = 0U;
                if (memory == nullptr ||
                    !memory->read64(oldStackPointer, value))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "POP stack source is unmapped or not readable");
                state.registers[stackPointer] = oldStackPointer + 8U;
                state.registers[reg] = value;
            }
            state.rip = codeBase + static_cast<std::uint64_t>(cursor);
        } else if (hasRex && opcode >= 0x50U && opcode <= 0x5FU) {
            const bool isPop = opcode >= 0x58U;
            const auto rawRegister = static_cast<std::size_t>(
                isPop ? opcode - 0x58U : opcode - 0x50U);
            const auto reg = rawRegister + (((rex & 0x01U) != 0U) ? 8U : 0U);
            const auto stackPointer = registerIndex(Register64::rsp);
            if (!isPop) {
                if (state.registers[stackPointer] < 8U)
                    return failure(state, StopReason64::memoryFault, executed,
                                   "PUSH would underflow the guest stack pointer");
                const auto newStackPointer = state.registers[stackPointer] - 8U;
                const auto value = state.registers[reg];
                if (memory == nullptr ||
                    !memory->write64(newStackPointer, value))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "PUSH stack destination is unmapped or not writable");
                state.registers[stackPointer] = newStackPointer;
            } else {
                if (state.registers[stackPointer] >
                    std::numeric_limits<std::uint64_t>::max() - 8U)
                    return failure(state, StopReason64::memoryFault, executed,
                                   "POP would overflow the guest stack pointer");
                const auto oldStackPointer = state.registers[stackPointer];
                std::uint64_t value = 0U;
                if (memory == nullptr ||
                    !memory->read64(oldStackPointer, value))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "POP stack source is unmapped or not readable");
                state.registers[stackPointer] = oldStackPointer + 8U;
                state.registers[reg] = value;
            }
            state.rip = codeBase + static_cast<std::uint64_t>(cursor);
        } else if (!hasRex && (opcode == 0xEBU || opcode == 0xE9U)) {
            const std::size_t displacementSize = opcode == 0xEBU ? 1U : 4U;
            if (!hasRange(code, cursor, displacementSize))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated relative JMP displacement");
            const std::int64_t displacement = opcode == 0xEBU
                ? static_cast<std::int8_t>(code[cursor])
                : static_cast<std::int32_t>(readU32(code, cursor));
            cursor += displacementSize;
            std::uint64_t target = 0U;
            if (!relativeTarget(cursor, displacement, codeBase, target))
                return failure(state, StopReason64::invalidBranchTarget,
                               executed, "Relative JMP target address overflows");
            if (!isInCodeRange(target, codeBase, codeSize)) {
                if (codeBase == 0U)
                    return failure(state, StopReason64::invalidBranchTarget,
                                   executed, "Relative JMP target is outside the code buffer");
                state.rip = target;
                return failure(state, StopReason64::externalBranch,
                               executed + 1U, "Relative JMP leaves the current code region");
            }
            state.rip = target;
        } else if (!hasRex && opcode >= 0x70U && opcode <= 0x7FU) {
            if (!hasRange(code, cursor, 1U))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated short Jcc displacement");
            const auto displacement = static_cast<std::int8_t>(code[cursor++]);
            if (conditionMet(static_cast<std::uint8_t>(opcode & 0x0FU),
                             state.rflags)) {
                std::uint64_t target = 0U;
                if (!relativeTarget(cursor, displacement, codeBase, target))
                    return failure(state, StopReason64::invalidBranchTarget,
                                   executed, "Short Jcc target address overflows");
                if (!isInCodeRange(target, codeBase, codeSize)) {
                    if (codeBase == 0U)
                        return failure(state, StopReason64::invalidBranchTarget,
                                       executed, "Short Jcc target is outside the code buffer");
                    state.rip = target;
                    return failure(state, StopReason64::externalBranch,
                                   executed + 1U, "Short Jcc leaves the current code region");
                }
                state.rip = target;
            } else {
                state.rip = codeBase + static_cast<std::uint64_t>(cursor);
            }
        } else if (!hasRex && opcode == 0x0FU) {
            if (!hasRange(code, cursor, 1U))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated two-byte opcode");
            const auto secondOpcode = code[cursor++];
            if (secondOpcode < 0x80U || secondOpcode > 0x8FU)
                return failure(state, StopReason64::invalidOpcode, executed,
                               "Unsupported 0F-prefixed x64 opcode");
            if (!hasRange(code, cursor, 4U))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated near Jcc displacement");
            const auto displacement =
                static_cast<std::int32_t>(readU32(code, cursor));
            cursor += 4U;
            if (conditionMet(static_cast<std::uint8_t>(secondOpcode & 0x0FU),
                             state.rflags)) {
                std::uint64_t target = 0U;
                if (!relativeTarget(cursor, displacement, codeBase, target))
                    return failure(state, StopReason64::invalidBranchTarget,
                                   executed, "Near Jcc target address overflows");
                if (!isInCodeRange(target, codeBase, codeSize)) {
                    if (codeBase == 0U)
                        return failure(state, StopReason64::invalidBranchTarget,
                                       executed, "Near Jcc target is outside the code buffer");
                    state.rip = target;
                    return failure(state, StopReason64::externalBranch,
                                   executed + 1U, "Near Jcc leaves the current code region");
                }
                state.rip = target;
            } else {
                state.rip = codeBase + static_cast<std::uint64_t>(cursor);
            }
        } else if (opcode == 0x90U && !hasRex) {
            state.rip = codeBase + static_cast<std::uint64_t>(cursor);
        } else if (opcode >= 0xB8U && opcode <= 0xBFU &&
                   hasRex && (rex & 0x08U) != 0U) {
            if (!hasRange(code, cursor, 8U))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated MOV r64,imm64");
            const auto reg = static_cast<std::size_t>(opcode - 0xB8U) +
                (((rex & 0x01U) != 0U) ? 8U : 0U);
            state.registers[reg] = readU64(code, cursor);
            state.rip = codeBase + static_cast<std::uint64_t>(cursor + 8U);
        } else if (opcode == 0x05U || opcode == 0x0DU ||
                   opcode == 0x25U || opcode == 0x2DU ||
                   opcode == 0x35U || opcode == 0x3DU) {
            // Accumulator immediate arithmetic/logical operations.
            const std::size_t width =
                hasRex && (rex & 0x08U) != 0U ? 8U
                : (operandSize16 ? 2U : 4U);
            const std::size_t immediateWidth = width == 8U ? 4U : width;
            if (!hasRange(code, cursor, immediateWidth))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated arithmetic accumulator immediate");
            std::uint64_t immediate = immediateWidth == 2U
                ? static_cast<std::uint64_t>(readU16(code, cursor))
                : static_cast<std::uint64_t>(readU32(code, cursor));
            if (width == 8U) {
                immediate = static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(
                        static_cast<std::int32_t>(immediate)));
            }
            const auto accumulator = registerIndex(Register64::rax);
            const auto left = state.registers[accumulator] & widthMask(width);
            const auto right = immediate & widthMask(width);
            std::uint64_t result = 0U;
            if (opcode == 0x05U) {
                result = (left + right) & widthMask(width);
                updateWidthAddFlags(state, left, right, left + right, width);
            } else if (opcode == 0x0DU) {
                result = left | right;
                updateWidthLogicFlags(state, result, width);
            } else if (opcode == 0x25U) {
                result = left & right;
                updateWidthLogicFlags(state, result, width);
            } else if (opcode == 0x2DU || opcode == 0x3DU) {
                result = (left - right) & widthMask(width);
                updateWidthSubFlags(state, left, right, result, width);
            } else {
                result = left ^ right;
                updateWidthLogicFlags(state, result, width);
            }
            if (opcode != 0x3DU) {
                if (width == 2U) {
                    state.registers[accumulator] =
                        (state.registers[accumulator] & ~0xFFFFULL) | result;
                } else {
                    writeGprWidth(state, accumulator, result, true);
                }
            }
            state.rip = codeBase +
                static_cast<std::uint64_t>(cursor + immediateWidth);
        } else if (opcode == 0x3DU) {
            // CMP accumulator, immediate (AL/AX/EAX/RAX).
            const std::size_t width =
                hasRex && (rex & 0x08U) != 0U ? 8U
                : (operandSize16 ? 2U : 4U);
            const std::size_t immediateWidth = width == 8U ? 4U : width;
            if (!hasRange(code, cursor, immediateWidth))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated CMP accumulator immediate");
            std::uint64_t immediate = immediateWidth == 2U
                ? static_cast<std::uint64_t>(readU16(code, cursor))
                : static_cast<std::uint64_t>(readU32(code, cursor));
            if (width == 8U) {
                immediate = static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(
                        static_cast<std::int32_t>(immediate)));
            }
            const auto left = state.registers[
                registerIndex(Register64::rax)] & widthMask(width);
            const auto right = immediate & widthMask(width);
            const auto result = (left - right) & widthMask(width);
            updateWidthSubFlags(state, left, right, result, width);
            state.rip = codeBase + static_cast<std::uint64_t>(
                cursor + immediateWidth);
        } else if (opcode >= 0xA0U && opcode <= 0xA3U) {
            // MOV accumulator <-> absolute memory offset (moffs).
            // In 64-bit mode the address field is always 64 bits.
            if (!hasRange(code, cursor, 8U))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated MOV moffs address");
            const auto address = readU64(code, cursor);
            cursor += 8U;
            const bool isLoad = opcode == 0xA0U || opcode == 0xA1U;
            const std::size_t width = (opcode == 0xA0U || opcode == 0xA2U)
                ? 1U : (hasRex && (rex & 0x08U) != 0U ? 8U
                       : (operandSize16 ? 2U : 4U));
            const Operand accumulator{true, registerIndex(Register64::rax), 0U};
            if (isLoad) {
                std::uint64_t value = 0U;
                bool readOk = false;
                if (width == 8U)
                    readOk = memory != nullptr && memory->read64(address, value);
                else
                    readOk = readOperandWidth(Operand{false, 0U, address},
                                              state, memory, width, hasRex, value);
                if (!readOk)
                    return failure(state, StopReason64::memoryFault, executed,
                                   "MOV moffs source is unmapped or unreadable");
                if (!writeOperandWidth(accumulator, state, nullptr, width,
                                       hasRex, value))
                    return failure(state, StopReason64::invalidState, executed,
                                   "Invalid MOV moffs accumulator width");
            } else {
                std::uint64_t value = 0U;
                if (width == 8U)
                    value = state.registers[registerIndex(Register64::rax)];
                else if (!readOperandWidth(accumulator, state, nullptr, width,
                                           hasRex, value))
                    return failure(state, StopReason64::invalidState, executed,
                                   "Invalid MOV moffs accumulator width");
                const bool writeOk = width == 8U
                    ? memory != nullptr && memory->write64(address, value)
                    : writeOperandWidth(Operand{false, 0U, address}, state,
                                        memory, width, hasRex, value);
                if (!writeOk)
                    return failure(state, StopReason64::memoryFault, executed,
                                   "MOV moffs destination is unmapped or not writable");
            }
            state.rip = codeBase + static_cast<std::uint64_t>(cursor);
        } else if (opcode == 0xF6U || opcode == 0xF7U) {
            // TEST and unary 16/32/64-bit groups. TEST (/0 and the
            // undocumented /1 alias) is common in compiler-generated
            // null checks and bit-mask conditions.
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase,
                             decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            const auto operation = decoded.reg & 7U;
            const std::size_t width = opcode == 0xF6U ? 1U :
                (hasRex && (rex & 0x08U) != 0U
                    ? 8U : (operandSize16 ? 2U : 4U));
            std::size_t nextInstruction = decoded.next;
            if (operation == 0U || operation == 1U) {
                // TEST r/m, immediate updates arithmetic flags without
                // modifying the destination. In 64-bit mode the immediate
                // is still imm32 and is sign-extended to 64 bits.
                const std::size_t immediateWidth = width == 8U ? 4U : width;
                if (!hasRange(code, decoded.next, immediateWidth))
                    return failure(state, StopReason64::truncatedInstruction,
                                   executed, "Truncated TEST immediate");
                std::uint64_t operand = 0U;
                if (!readOperandWidth(decoded.rm, state, memory, width,
                                      hasRex, operand))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "TEST source is unmapped or unreadable");
                std::uint64_t immediate = immediateWidth == 1U
                    ? code[decoded.next]
                    : (immediateWidth == 2U
                        ? readU16(code, decoded.next)
                        : readU32(code, decoded.next));
                if (width == 8U)
                    immediate = static_cast<std::uint64_t>(
                        static_cast<std::int64_t>(
                            static_cast<std::int32_t>(immediate)));
                updateWidthLogicFlags(state, operand & immediate, width);
                nextInstruction += immediateWidth;
            } else if (operation == 3U) {
                // NEG r/m16/32/64.
                std::uint64_t operand = 0U;
                if (!readOperandWidth(decoded.rm, state, memory, width,
                                      hasRex, operand))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "NEG source is unmapped or unreadable");
                const auto mask = widthMask(width);
                operand &= mask;
                const auto result = (0U - operand) & mask;
                updateWidthSubFlags(state, 0U, operand, result, width);
                if (operand != 0U) state.rflags |= flags64::carry;
                if (!writeOperandWidth(decoded.rm, state, memory, width,
                                       hasRex, result))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "NEG destination is unmapped or not writable");
            } else if (operation == 6U) {
                // Unsigned double-width divide: DX:AX, EDX:EAX, or RDX:RAX.
                std::uint64_t divisor = 0U;
                if (!readOperandWidth(decoded.rm, state, memory, width,
                                      hasRex, divisor))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "DIV divisor is unmapped or unreadable");
                const auto mask = widthMask(width);
                const auto rax = state.registers[registerIndex(Register64::rax)] & mask;
                const auto rdx = state.registers[registerIndex(Register64::rdx)] & mask;
                const auto bits = static_cast<unsigned int>(width * 8U);
                const UInt128 dividend =
                    (static_cast<UInt128>(rdx) << bits) | rax;
                const UInt128 maximum = mask;
                if (divisor == 0U)
                    return failure(state, StopReason64::invalidState, executed,
                                   "DIV divide error");
                const auto quotient = dividend / divisor;
                const auto remainder = dividend % divisor;
                if (quotient > maximum)
                    return failure(state, StopReason64::invalidState, executed,
                                   "DIV divide error");
                const auto quotientBits = static_cast<std::uint64_t>(quotient);
                const auto remainderBits = static_cast<std::uint64_t>(remainder);
                if (width == 2U) {
                    const auto oldRax = state.registers[registerIndex(Register64::rax)];
                    const auto oldRdx = state.registers[registerIndex(Register64::rdx)];
                    state.registers[registerIndex(Register64::rax)] =
                        (oldRax & ~0xffffULL) | quotientBits;
                    state.registers[registerIndex(Register64::rdx)] =
                        (oldRdx & ~0xffffULL) | remainderBits;
                } else {
                    writeGprWidth(state, registerIndex(Register64::rax),
                                  quotientBits, width == 8U);
                    writeGprWidth(state, registerIndex(Register64::rdx),
                                  remainderBits, width == 8U);
                }
            } else if (operation == 7U) {
                // Signed double-width divide: DX:AX, EDX:EAX, or RDX:RAX.
                std::uint64_t divisorBits = 0U;
                if (!readOperandWidth(decoded.rm, state, memory, width,
                                      hasRex, divisorBits))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "IDIV divisor is unmapped or unreadable");
                const auto rax = state.registers[registerIndex(Register64::rax)];
                const auto rdx = state.registers[registerIndex(Register64::rdx)];
                std::uint64_t quotientBits = 0U;
                std::uint64_t remainderBits = 0U;
                bool divideError = false;
                Int128 dividend = 0;
                Int128 divisor = 0;
                if (width == 2U) {
                    const auto dividendBits =
                        ((rdx & 0xffffU) << 16U) | (rax & 0xffffU);
                    const auto high = static_cast<std::int16_t>(
                        (dividendBits >> 16U) & 0xffffU);
                    dividend = static_cast<Int128>(high) * 65536 +
                               static_cast<Int128>(dividendBits & 0xffffU);
                    divisor = static_cast<std::int16_t>(divisorBits);
                } else if (width == 4U) {
                    const auto dividendBits =
                        ((rdx & 0xffffffffULL) << 32U) | (rax & 0xffffffffULL);
                    const auto high = static_cast<std::int32_t>(
                        dividendBits >> 32U);
                    dividend = static_cast<Int128>(high) *
                               (static_cast<Int128>(1) << 32U) +
                               static_cast<Int128>(dividendBits & 0xffffffffULL);
                    divisor = static_cast<std::int32_t>(divisorBits);
                } else {
                    dividend =
                        static_cast<Int128>(
                            static_cast<std::int64_t>(rdx)) *
                            (static_cast<Int128>(1) << 64U) +
                        static_cast<Int128>(rax);
                    divisor = static_cast<std::int64_t>(divisorBits);
                }
                if (divisor == 0) {
                    divideError = true;
                } else {
                    const auto quotient = dividend / divisor;
                    const auto remainder = dividend % divisor;
                    const auto minimum = width == 2U
                        ? static_cast<Int128>(-32768)
                        : (width == 4U
                            ? static_cast<Int128>(
                                std::numeric_limits<std::int32_t>::min())
                            : static_cast<Int128>(
                                std::numeric_limits<std::int64_t>::min()));
                    const auto maximum = width == 2U
                        ? static_cast<Int128>(32767)
                        : (width == 4U
                            ? static_cast<Int128>(
                                std::numeric_limits<std::int32_t>::max())
                            : static_cast<Int128>(
                                std::numeric_limits<std::int64_t>::max()));
                    if (quotient < minimum || quotient > maximum) {
                        divideError = true;
                    } else {
                        quotientBits = static_cast<std::uint64_t>(quotient) &
                                       widthMask(width);
                        remainderBits = static_cast<std::uint64_t>(remainder) &
                                        widthMask(width);
                    }
                }
                if (divideError)
                    return failure(state, StopReason64::invalidState, executed,
                                   "IDIV divide error");
                if (width == 2U) {
                    state.registers[registerIndex(Register64::rax)] =
                        (rax & ~0xffffULL) | quotientBits;
                    state.registers[registerIndex(Register64::rdx)] =
                        (rdx & ~0xffffULL) | remainderBits;
                } else {
                    writeGprWidth(state, registerIndex(Register64::rax),
                                  quotientBits, width == 8U);
                    writeGprWidth(state, registerIndex(Register64::rdx),
                                  remainderBits, width == 8U);
                }
            } else {
                return failure(state, StopReason64::invalidOpcode, executed,
                               "Unsupported F7 unary group extension /" +
                                   std::to_string(operation));
            }
            state.rip = codeBase + static_cast<std::uint64_t>(nextInstruction);
        } else if (opcode == 0xC1U) {
            // Immediate shifts: SHL (/4), SHR (/5), SAR (/7).
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase,
                             decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            if (!hasRange(code, decoded.next, 1U))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated immediate shift count");
            const auto operation = decoded.reg & 7U;
            if (operation != 4U && operation != 5U && operation != 7U)
                return failure(state, StopReason64::invalidOpcode, executed,
                               "Unsupported immediate shift group extension");
            const std::size_t width = hasRex && (rex & 0x08U) != 0U
                ? 8U : (operandSize16 ? 2U : 4U);
            const unsigned int countMask = width == 8U ? 0x3FU : 0x1FU;
            const unsigned int count = code[decoded.next] & countMask;
            std::uint64_t value = 0U;
            if (!readOperandWidth(decoded.rm, state, memory, width,
                                  hasRex, value))
                return failure(state, StopReason64::memoryFault, executed,
                               "Shift destination is unmapped or unreadable");
            const auto mask = widthMask(width);
            const auto signBit = 1ULL << (width * 8U - 1U);
            value &= mask;
            if (count != 0U) {
                std::uint64_t result = 0U;
                bool carryOut = false;
                if (operation == 4U) {
                    if (count <= width * 8U)
                        carryOut = ((value >> (width * 8U - count)) & 1U) != 0U;
                    result = count < width * 8U ? (value << count) & mask : 0U;
                } else if (operation == 5U) {
                    if (count <= width * 8U)
                        carryOut = ((value >> (count - 1U)) & 1U) != 0U;
                    result = count < width * 8U ? value >> count : 0U;
                } else {
                    const bool negative = (value & signBit) != 0U;
                    if (count <= width * 8U)
                        carryOut = ((value >> (count - 1U)) & 1U) != 0U;
                    if (count >= width * 8U)
                        result = negative ? mask : 0U;
                    else {
                        result = value >> count;
                        if (negative)
                            result |= mask ^ (mask >> count);
                    }
                }
                updateWidthLogicFlags(state, result, width);
                if (carryOut) state.rflags |= flags64::carry;
                if (operation == 4U && count == 1U &&
                    (((result & signBit) != 0U) != carryOut))
                    state.rflags |= flags64::overflow;
                else if (operation == 5U && count == 1U &&
                         (value & signBit) != 0U)
                    state.rflags |= flags64::overflow;
                else if (operation == 7U)
                    state.rflags &= ~flags64::overflow;
                if (!writeOperandWidth(decoded.rm, state, memory, width,
                                       hasRex, result))
                    return failure(state, StopReason64::memoryFault, executed,
                                   "Shift destination is not writable");
            }
            state.rip = codeBase + static_cast<std::uint64_t>(
                decoded.next + 1U);
        } else if (opcode == 0xC6U || opcode == 0xC7U) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            if ((decoded.reg & 7U) != 0U)
                return failure(state, StopReason64::invalidOpcode, executed,
                               "Unsupported MOV immediate ModRM extension");
            const std::size_t width = opcode == 0xC6U ? 1U
                : (hasRex && (rex & 0x08U) != 0U ? 8U
                   : (operandSize16 ? 2U : 4U));
            const std::size_t immediateWidth = width == 8U ? 4U : width;
            if (!hasRange(code, decoded.next, immediateWidth))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated MOV immediate-to-r/m operand");
            std::uint64_t value = 0U;
            if (immediateWidth == 1U)
                value = code[decoded.next];
            else if (immediateWidth == 2U)
                value = readU16(code, decoded.next);
            else
                value = readU32(code, decoded.next);
            if (width == 8U)
                value = static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(static_cast<std::int32_t>(value)));
            if (!writeOperandWidth(decoded.rm, state, memory, width,
                                   hasRex, value))
                return failure(state, StopReason64::memoryFault, executed,
                               "MOV immediate destination is unmapped or not writable");
            state.rip = codeBase + static_cast<std::uint64_t>(
                decoded.next + immediateWidth);
        } else if (opcode == 0x88U || opcode == 0x8AU) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            const Operand regOperand{true, decoded.reg, 0U};
            const bool reverse = opcode == 0x8AU;
            const Operand& destination = reverse ? regOperand : decoded.rm;
            const Operand& source = reverse ? decoded.rm : regOperand;
            std::uint64_t value = 0U;
            if (!readOperandWidth(source, state, memory, 1U, hasRex, value))
                return failure(state, StopReason64::memoryFault, executed,
                               "8-bit MOV source is unmapped or unreadable");
            if (!writeOperandWidth(destination, state, memory, 1U,
                                   hasRex, value))
                return failure(state, StopReason64::memoryFault, executed,
                               "8-bit MOV destination is unmapped or not writable");
            state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
        } else if (opcode == 0x89U || opcode == 0x8BU) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            const std::size_t width =
                hasRex && (rex & 0x08U) != 0U ? 8U
                : (operandSize16 ? 2U : 4U);
            const Operand regOperand{true, decoded.reg, 0U};
            const bool reverse = opcode == 0x8BU;
            const Operand& destination = reverse ? regOperand : decoded.rm;
            const Operand& source = reverse ? decoded.rm : regOperand;
            std::uint64_t value = 0U;
            const bool readOk = width == 8U
                ? readOperand(source, state, memory, value)
                : readOperandWidth(source, state, memory, width, hasRex, value);
            if (!readOk)
                return failure(state, StopReason64::memoryFault, executed,
                               "MOV source is unmapped or unreadable");
            if (!writeOperandWidth(destination, state, memory, width,
                                   hasRex, value))
                return failure(state, StopReason64::memoryFault, executed,
                               "MOV destination is unmapped or not writable");
            state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
        } else if (opcode >= 0xB8U && opcode <= 0xBFU) {
            const bool is64Bit = hasRex && (rex & 0x08U) != 0U;
            const std::size_t immediateWidth =
                is64Bit ? 8U : (operandSize16 ? 2U : 4U);
            if (!hasRange(code, cursor, immediateWidth))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated MOV register immediate");
            const auto reg = static_cast<std::size_t>(opcode - 0xB8U) +
                ((hasRex && (rex & 0x01U) != 0U) ? 8U : 0U);
            const std::uint64_t value = is64Bit
                ? readU64(code, cursor)
                : (operandSize16
                    ? static_cast<std::uint64_t>(readU16(code, cursor))
                    : static_cast<std::uint64_t>(readU32(code, cursor)));
            if (immediateWidth == 2U)
                (void)writeOperandWidth(Operand{true, reg, 0U}, state,
                                        nullptr, 2U, hasRex, value);
            else
                writeGprWidth(state, reg, value, is64Bit);
            state.rip = codeBase + static_cast<std::uint64_t>(cursor + immediateWidth);
        } else if (opcode == 0x8DU) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            if (decoded.rm.isRegister)
                return failure(state, StopReason64::invalidOpcode, executed,
                               "LEA requires a memory addressing form");
            const std::size_t width =
                hasRex && (rex & 0x08U) != 0U ? 8U
                : (operandSize16 ? 2U : 4U);
            if (!writeOperandWidth(Operand{true, decoded.reg, 0U}, state,
                                   nullptr, width, hasRex,
                                   decoded.rm.address))
                return failure(state, StopReason64::invalidState, executed,
                               "LEA destination register is invalid");
            state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
        } else if (opcode == 0x80U || opcode == 0x81U || opcode == 0x83U) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);

            const std::size_t width = opcode == 0x80U ? 1U :
                ((hasRex && (rex & 0x08U) != 0U) ? 8U :
                 (operandSize16 ? 2U : 4U));
            const std::size_t immediateWidth =
                (opcode == 0x80U || opcode == 0x83U) ? 1U :
                (width == 2U ? 2U : 4U);
            if (!hasRange(code, decoded.next, immediateWidth))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, "Truncated arithmetic immediate");

            std::uint64_t immediateValue = immediateWidth == 1U
                ? static_cast<std::uint64_t>(code[decoded.next])
                : immediateWidth == 2U
                    ? static_cast<std::uint64_t>(readU16(code, decoded.next))
                    : static_cast<std::uint64_t>(readU32(code, decoded.next));
            if (opcode == 0x83U ||
                (opcode == 0x81U && width == 8U))
                immediateValue = static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(
                        immediateWidth == 1U
                            ? static_cast<std::int8_t>(immediateValue)
                            : static_cast<std::int32_t>(immediateValue)));

            const auto operation = decoded.reg & 7U;
            if (operation != 0U && operation != 1U && operation != 2U &&
                operation != 3U && operation != 4U && operation != 5U &&
                operation != 6U && operation != 7U)
                return failure(state, StopReason64::invalidOpcode, executed,
                               "Unsupported arithmetic immediate group");

            std::uint64_t left = 0U;
            if (!readOperandWidth(decoded.rm, state, memory, width,
                                  hasRex, left))
                return failure(state, StopReason64::memoryFault, executed,
                               "Arithmetic immediate destination is unreadable");
            const auto mask = widthMask(width);
            left &= mask;
            const auto right = immediateValue & mask;
            std::uint64_t result = 0U;
            bool shouldWrite = operation != 7U;
            const auto carryIn = (state.rflags & flags64::carry) != 0U ? 1ULL : 0ULL;
            switch (operation) {
            case 0U: // ADD
                result = (left + right) & mask;
                updateWidthAddFlags(state, left, right, left + right, width);
                break;
            case 1U: // OR
                result = left | right;
                updateWidthLogicFlags(state, result, width);
                break;
            case 2U: // ADC
                result = (left + right + carryIn) & mask;
                updateWidthAdcFlags(state, left, right, carryIn,
                                    left + right + carryIn, width);
                break;
            case 3U: // SBB
                result = (left - right - carryIn) & mask;
                updateWidthSbbFlags(state, left, right, carryIn, result, width);
                break;
            case 4U: // AND
                result = left & right;
                updateWidthLogicFlags(state, result, width);
                break;
            case 5U: // SUB
            case 7U: // CMP
                result = (left - right) & mask;
                updateWidthSubFlags(state, left, right, result, width);
                break;
            case 6U: // XOR
                result = left ^ right;
                updateWidthLogicFlags(state, result, width);
                break;
            default:
                return failure(state, StopReason64::invalidOpcode, executed,
                               "Unsupported arithmetic immediate group");
            }
            if (shouldWrite &&
                !writeOperandWidth(decoded.rm, state, memory, width,
                                   hasRex, result))
                return failure(state, StopReason64::memoryFault, executed,
                               "Arithmetic immediate destination is not writable");
            state.rip = codeBase + static_cast<std::uint64_t>(
                decoded.next + immediateWidth);
        } else if (
            (opcode == 0x00U || opcode == 0x01U || opcode == 0x02U ||
             opcode == 0x03U || opcode == 0x08U || opcode == 0x09U ||
             opcode == 0x0AU || opcode == 0x0BU ||
             opcode == 0x18U || opcode == 0x19U ||
             opcode == 0x1AU || opcode == 0x1BU || opcode == 0x20U ||
             opcode == 0x21U || opcode == 0x22U || opcode == 0x23U ||
             opcode == 0x28U || opcode == 0x29U || opcode == 0x2AU ||
             opcode == 0x2BU || opcode == 0x30U || opcode == 0x31U ||
             opcode == 0x32U || opcode == 0x33U || opcode == 0x38U ||
             opcode == 0x39U || opcode == 0x3AU || opcode == 0x3BU ||
             opcode == 0x84U || opcode == 0x85U)) {
            DecodedModRm decoded{};
            std::string decodeError;
            if (!decodeModRm(code, cursor, rex, state, codeBase, decoded, decodeError))
                return failure(state, StopReason64::truncatedInstruction,
                               executed, decodeError);
            const bool byteWidth = (opcode & 1U) == 0U;
            const std::size_t width = byteWidth ? 1U :
                ((hasRex && (rex & 0x08U) != 0U) ? 8U :
                 (operandSize16 ? 2U : 4U));
            const bool reverse = opcode == 0x02U || opcode == 0x03U ||
                opcode == 0x0AU || opcode == 0x0BU ||
                opcode == 0x1AU || opcode == 0x1BU ||
                opcode == 0x22U || opcode == 0x23U ||
                opcode == 0x2AU || opcode == 0x2BU ||
                opcode == 0x32U || opcode == 0x33U ||
                opcode == 0x3AU || opcode == 0x3BU;
            const Operand regOperand{true, decoded.reg, 0U};
            const Operand& destination = reverse ? regOperand : decoded.rm;
            const Operand& source = reverse ? decoded.rm : regOperand;
            std::uint64_t left = 0U;
            std::uint64_t right = 0U;
            if (!readOperandWidth(destination, state, memory, width,
                                  hasRex, left) ||
                !readOperandWidth(source, state, memory, width,
                                  hasRex, right))
                return failure(state, StopReason64::memoryFault, executed,
                               "Guest arithmetic operand is unmapped or unreadable");
            const auto mask = widthMask(width);
            left &= mask;
            right &= mask;
            std::uint64_t result = right;
            bool shouldWrite = true;
            if (opcode <= 0x03U) {
                result = (left + right) & mask;
                updateWidthAddFlags(state, left, right, left + right, width);
            } else if (opcode >= 0x08U && opcode <= 0x0BU) {
                result = left | right;
                updateWidthLogicFlags(state, result, width);
            } else if (opcode >= 0x18U && opcode <= 0x1BU) {
                const auto borrowIn =
                    (state.rflags & flags64::carry) != 0U ? 1ULL : 0ULL;
                result = (left - right - borrowIn) & mask;
                updateWidthSbbFlags(state, left, right, borrowIn,
                                    result, width);
            } else if (opcode >= 0x20U && opcode <= 0x23U) {
                result = left & right;
                updateWidthLogicFlags(state, result, width);
            } else if (opcode >= 0x28U && opcode <= 0x2BU) {
                result = (left - right) & mask;
                updateWidthSubFlags(state, left, right, result, width);
            } else if (opcode >= 0x30U && opcode <= 0x33U) {
                result = left ^ right;
                updateWidthLogicFlags(state, result, width);
            } else if (opcode >= 0x38U && opcode <= 0x3BU) {
                result = (left - right) & mask;
                updateWidthSubFlags(state, left, right, result, width);
                shouldWrite = false;
            } else {
                result = left & right;
                updateWidthLogicFlags(state, result, width);
                shouldWrite = false;
            }
            if (shouldWrite &&
                !writeOperandWidth(destination, state, memory, width,
                                   hasRex, result))
                return failure(state, StopReason64::memoryFault, executed,
                               "Guest arithmetic destination is not writable");
            state.rip = codeBase + static_cast<std::uint64_t>(decoded.next);
        } else {
            std::string diagnostic =
                "Unsupported x64 opcode or prefix combination at RIP 0x";
            constexpr char hexDigits[] = "0123456789ABCDEF";
            auto address = state.rip;
            char addressBuffer[16]{};
            for (int index = 15; index >= 0; --index) {
                addressBuffer[index] = hexDigits[address & 0x0FULL];
                address >>= 4U;
            }
            diagnostic.append(addressBuffer, sizeof(addressBuffer));
            diagnostic += " (bytes:";
            for (auto index = instructionStart;
                 index < code.size() && index - instructionStart < 8U;
                 ++index) {
                diagnostic += " ";
                const auto value = code[index];
                diagnostic += hexDigits[(value >> 4U) & 0x0FU];
                diagnostic += hexDigits[value & 0x0FU];
            }
            diagnostic += ")";
            return failure(state, StopReason64::invalidOpcode, executed,
                           diagnostic);
        }
        ++executed;
    }
    return ExecutionResult64{state, StopReason64::completed, executed, {}};
}
} // namespace

ExecutionResult64 run64(std::span<const std::uint8_t> code,
                        CpuState64 initialState,
                        std::uint64_t instructionLimit) {
    return execute(code, nullptr, initialState, instructionLimit, 0U);
}
ExecutionResult64 run64(std::span<const std::uint8_t> code, Memory64& memory,
                        CpuState64 initialState,
                        std::uint64_t instructionLimit) {
    return execute(code, &memory, initialState, instructionLimit, 0U);
}

ExecutionResult64 run64FromMemory(Memory64& memory,
                                  std::uint64_t codeBase,
                                  std::uint64_t codeSize,
                                  CpuState64 initialState,
                                  std::uint64_t instructionLimit) {
    if (codeSize == 0U ||
        codeSize > static_cast<std::uint64_t>(
            std::numeric_limits<std::size_t>::max()) ||
        codeSize > static_cast<std::uint64_t>(memory.capacityBytes()) ||
        codeSize > std::numeric_limits<std::uint64_t>::max() - codeBase) {
        return failure(initialState, StopReason64::invalidState, 0U,
                       "Invalid or oversized x64 guest code region");
    }

    const auto hostSize = static_cast<std::size_t>(codeSize);
    if (!memory.canExecute(codeBase, hostSize)) {
        return failure(initialState, StopReason64::memoryFault, 0U,
                       "x64 instruction fetch region is not executable guest memory");
    }

    std::vector<std::uint8_t> code(hostSize);
    if (!memory.readBytes(codeBase, code)) {
        return failure(initialState, StopReason64::memoryFault, 0U,
                       "Could not read x64 instructions from guest memory");
    }

    if (initialState.rip == 0U) {
        initialState.rip = codeBase;
    }
    return execute(code, &memory, initialState, instructionLimit, codeBase);
}
} // namespace wincompat::cpu
