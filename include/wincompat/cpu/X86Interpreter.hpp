#pragma once

#include "wincompat/cpu/Memory32.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace wincompat::cpu {

enum class Register32 : std::size_t {
    eax = 0, ecx = 1, edx = 2, ebx = 3,
    esp = 4, ebp = 5, esi = 6, edi = 7
};

namespace flags {
inline constexpr std::uint32_t carry = 1U << 0U;
inline constexpr std::uint32_t reserved = 1U << 1U;
inline constexpr std::uint32_t parity = 1U << 2U;
inline constexpr std::uint32_t auxiliaryCarry = 1U << 4U;
inline constexpr std::uint32_t zero = 1U << 6U;
inline constexpr std::uint32_t sign = 1U << 7U;
inline constexpr std::uint32_t overflow = 1U << 11U;
} // namespace flags

struct CpuState32 {
    std::array<std::uint32_t, 8> registers{};
    std::uint32_t eip{0};
    std::uint32_t eflags{flags::reserved};
    // Base address of the active x86 FS segment (the TEB for Win32 threads).
    std::uint32_t fsBase{0U};
};

enum class StopReason {
    completed,
    instructionLimit,
    invalidOpcode,
    truncatedInstruction,
    invalidState,
    programTooLarge,
    memoryAccessViolation,
    stackFault,
    invalidBranch,
    externalCall,
    apiDispatchFailed
};

enum class MemoryAccessKind32 {
    read,
    write,
    execute
};

struct MemoryAccessFault32 {
    std::uint32_t instructionAddress{0U};
    std::uint32_t faultAddress{0U};
    MemoryAccessKind32 access{MemoryAccessKind32::read};
    // True when effective-address calculation exceeded the 32-bit guest
    // address space; faultAddress is then the UINT32_MAX sentinel.
    bool addressOverflow{false};
};

struct ExecutionResult {
    CpuState32 state{};
    StopReason reason{StopReason::completed};
    std::uint64_t instructionsExecuted{0};
    std::string error;
    std::optional<MemoryAccessFault32> memoryFault;

    [[nodiscard]] bool completed() const noexcept {
        return reason == StopReason::completed;
    }
};

// Register-only mode: NOP, MOV r32,imm32, ADD/SUB EAX,imm32 and
// ModRM register-to-register operations.
[[nodiscard]] ExecutionResult run32(
    std::span<const std::uint8_t> code,
    CpuState32 initialState = {},
    std::uint64_t instructionLimit = 100000);

// Bounded guest mode adds ModRM/SIB memory operands, PUSH/POP, CALL/RET,
// CMP, logic instructions, and short/near branches. All data accesses pass
// through Memory32 and all stack-pointer changes pass through Stack32.
[[nodiscard]] ExecutionResult run32(
    std::span<const std::uint8_t> code,
    CpuState32 initialState,
    Memory32& memory,
    Stack32& stack,
    std::uint64_t instructionLimit = 100000);

// Fetches instructions from an executable guest-memory region. EIP contains
// an absolute guest address; CALL targets outside this region are reported as
// externalCall so a trusted runtime dispatcher can handle registered thunks.
[[nodiscard]] ExecutionResult run32FromMemory(
    Memory32& memory,
    Stack32& stack,
    std::uint32_t codeBase,
    std::uint32_t codeSize,
    CpuState32 initialState = {},
    std::uint64_t instructionLimit = 100000);

} // namespace wincompat::cpu
