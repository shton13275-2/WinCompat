#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace wincompat::cpu {

// Architectural register order used by the x86-64 decoder and runtime.
// The first eight entries intentionally mirror the legacy x86 register order.
enum class Register64 : std::size_t {
    rax = 0, rcx = 1, rdx = 2, rbx = 3,
    rsp = 4, rbp = 5, rsi = 6, rdi = 7,
    r8 = 8, r9 = 9, r10 = 10, r11 = 11,
    r12 = 12, r13 = 13, r14 = 14, r15 = 15
};

namespace flags64 {
inline constexpr std::uint64_t carry = 1ULL << 0U;
inline constexpr std::uint64_t reserved = 1ULL << 1U;
inline constexpr std::uint64_t parity = 1ULL << 2U;
inline constexpr std::uint64_t auxiliaryCarry = 1ULL << 4U;
inline constexpr std::uint64_t zero = 1ULL << 6U;
inline constexpr std::uint64_t sign = 1ULL << 7U;
inline constexpr std::uint64_t trap = 1ULL << 8U;
inline constexpr std::uint64_t interruptEnable = 1ULL << 9U;
inline constexpr std::uint64_t direction = 1ULL << 10U;
inline constexpr std::uint64_t overflow = 1ULL << 11U;
}

// Register and segment-base state only. This is deliberately not an
// instruction interpreter or a promise of x64 execution support.
struct CpuState64 {
    std::array<std::uint64_t, 16> registers{};
    // Legacy SSE XMM register file (128 bits per register).
    std::array<std::array<std::uint8_t, 16>, 16> xmmRegisters{};
    std::uint64_t rip{0U};
    std::uint64_t rflags{flags64::reserved};
    std::uint64_t fsBase{0U};
    std::uint64_t gsBase{0U};
};

[[nodiscard]] constexpr std::size_t registerIndex(Register64 reg) noexcept {
    return static_cast<std::size_t>(reg);
}

static_assert(registerIndex(Register64::rax) == 0U);
static_assert(registerIndex(Register64::rdi) == 7U);
static_assert(registerIndex(Register64::r8) == 8U);
static_assert(registerIndex(Register64::r15) == 15U);

} // namespace wincompat::cpu
