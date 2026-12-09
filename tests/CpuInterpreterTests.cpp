#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {

using wincompat::cpu::CpuState32;
using wincompat::cpu::Register32;
using wincompat::cpu::StopReason;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    {
        const std::vector<std::uint8_t> code{
            0xB8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
            0xB9, 0xEF, 0xCD, 0xAB, 0x90, // mov ecx, 0x90ABCDEF
            0x90                          // nop
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(), "runs MOV and NOP instructions");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::eax)] ==
                         0x12345678U,
                     "MOV writes EAX");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::ecx)] ==
                         0x90ABCDEFU,
                     "MOV writes ECX");
        ok &= expect(result.state.eip == code.size(),
                     "advances EIP to the end of code");
        ok &= expect(result.instructionsExecuted == 3U,
                     "counts executed instructions");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 0xFF, 0xFF, 0xFF, 0x7F, // mov eax, 0x7fffffff
            0x05, 0x01, 0x00, 0x00, 0x00  // add eax, 1
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(), "runs ADD immediate");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::eax)] ==
                         0x80000000U,
                     "ADD wraps as a 32-bit operation");
        ok &= expect((result.state.eflags &
                      wincompat::cpu::flags::overflow) != 0U,
                     "ADD sets signed overflow");
        ok &= expect((result.state.eflags &
                      wincompat::cpu::flags::sign) != 0U,
                     "ADD sets sign flag");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0
            0x2D, 0x01, 0x00, 0x00, 0x00  // sub eax, 1
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(), "runs SUB immediate");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::eax)] ==
                         0xFFFFFFFFU,
                     "SUB wraps as a 32-bit operation");
        ok &= expect((result.state.eflags &
                      wincompat::cpu::flags::carry) != 0U,
                     "SUB sets borrow/carry flag");
        ok &= expect((result.state.eflags &
                      wincompat::cpu::flags::sign) != 0U,
                     "SUB sets sign flag");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0
            0x05, 0x00, 0x00, 0x00, 0x00  // add eax, 0
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect((result.state.eflags &
                      wincompat::cpu::flags::zero) != 0U,
                     "ADD sets zero flag");
        ok &= expect((result.state.eflags &
                      wincompat::cpu::flags::parity) != 0U,
                     "ADD sets even parity flag");
    }

    {
        const std::vector<std::uint8_t> code{};
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(), "accepts an empty code buffer");
        ok &= expect(result.instructionsExecuted == 0U,
                     "executes no instructions for an empty buffer");
    }

    {
        const std::vector<std::uint8_t> code{0xCC};
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.reason == StopReason::invalidOpcode,
                     "rejects unsupported opcodes");
        ok &= expect(result.instructionsExecuted == 0U,
                     "does not count an unsupported opcode");
        ok &= expect(result.state.eip == 0U,
                     "keeps EIP at an unsupported opcode");
    }

    {
        const std::vector<std::uint8_t> code{0x0F};
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.reason == StopReason::truncatedInstruction,
                     "rejects an incomplete two-byte opcode");
    }

    {
        const std::vector<std::uint8_t> code{0xB8, 0x11, 0x22};
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.reason == StopReason::truncatedInstruction,
                     "rejects a truncated MOV immediate");
        ok &= expect(result.state.eip == 0U,
                     "keeps EIP at a truncated instruction");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 0x01, 0x00, 0x00, 0x00,
            0x05, 0x01, 0x00, 0x00, 0x00
        };
        const auto result = wincompat::cpu::run32(code, {}, 1U);
        ok &= expect(result.reason == StopReason::instructionLimit,
                     "stops at the instruction budget");
        ok &= expect(result.instructionsExecuted == 1U,
                     "does not exceed the instruction budget");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::eax)] == 1U,
                     "preserves completed work before budget exhaustion");
        ok &= expect(result.state.eip == 5U,
                     "leaves EIP at the next instruction");
    }

    {
        const std::vector<std::uint8_t> code{0x90};
        CpuState32 initialState{};
        initialState.eip = 2U;
        const auto result = wincompat::cpu::run32(code, initialState);
        ok &= expect(result.reason == StopReason::invalidState,
                     "rejects an initial EIP outside the code buffer");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 0x01, 0x00, 0x00, 0x00,
            0x05, 0xFF, 0xFF, 0xFF, 0xFF
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(), "runs arithmetic to zero");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::eax)] == 0U,
                     "arithmetic result is zero");
        ok &= expect((result.state.eflags &
                      wincompat::cpu::flags::zero) != 0U,
                     "arithmetic sets zero flag");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
