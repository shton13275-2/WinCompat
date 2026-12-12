#include "wincompat/cpu/X64Interpreter.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main() {
    using namespace wincompat::cpu;
    bool ok = true;

    constexpr std::array<std::uint8_t, 29> code{
        0x48U, 0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, // mov rax, 1
        0x49U, 0xB9U, 0x0AU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, // mov r9, 10
        0x48U, 0x05U, 0x02U, 0x00U, 0x00U, 0x00U, // add rax, 2
        0x48U, 0x2DU, 0x01U
    };
    const auto truncated = run64(code);
    ok &= expect(truncated.reason == StopReason64::truncatedInstruction,
                 "detects a truncated final arithmetic immediate");

    constexpr std::array<std::uint8_t, 33> completeCode{
        0x48U, 0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U,
        0x49U, 0xB9U, 0x0AU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U,
        0x48U, 0x05U, 0x02U, 0x00U, 0x00U, 0x00U,
        0x48U, 0x2DU, 0x01U, 0x00U, 0x00U, 0x00U
    };
    const auto result = run64(completeCode);
    ok &= expect(result.completed(), "executes the initial x64 instruction subset");
    ok &= expect(result.state.registers[registerIndex(Register64::rax)] == 2U,
                 "executes 64-bit ADD and SUB on RAX");
    ok &= expect(result.state.registers[registerIndex(Register64::r9)] == 10U,
                 "uses REX.B to address the extended R9 register");
    ok &= expect(result.instructionsExecuted == 4U,
                 "counts each successfully executed instruction");

    constexpr std::array<std::uint8_t, 1> nop{0x90U};
    const auto limited = run64(nop, {}, 0U);
    ok &= expect(limited.reason == StopReason64::instructionLimit,
                 "enforces the instruction budget");

    constexpr std::array<std::uint8_t, 1> bad{0xCCU};
    const auto invalid = run64(bad);
    ok &= expect(invalid.reason == StopReason64::invalidOpcode,
                 "rejects unsupported opcodes");

    CpuState64 invalidState{};
    invalidState.rip = 2U;
    ok &= expect(run64(nop, invalidState).reason == StopReason64::invalidState,
                 "rejects an initial RIP outside the code buffer");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
