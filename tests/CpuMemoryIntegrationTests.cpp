#include "wincompat/cpu/X86Interpreter.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {

using wincompat::cpu::CpuState32;
using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::cpu::Register32;
using wincompat::cpu::Stack32;
using wincompat::cpu::StopReason;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\\n';
    }
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    {
        Memory32 memory(64U);
        ok &= expect(memory.map(0x2000U, 16U), "maps guest data memory");
        Stack32 stack(memory, 0x8000U, 16U);
        ok &= expect(stack.valid(), "creates guest stack");

        const std::vector<std::uint8_t> code{
            0xB8, 0x44, 0x33, 0x22, 0x11,
            0xA3, 0x00, 0x20, 0x00, 0x00,
            0xB8, 0x00, 0x00, 0x00, 0x00,
            0xA1, 0x00, 0x20, 0x00, 0x00,
            0x50,
            0xB8, 0x00, 0x00, 0x00, 0x00,
            0x59,
            0x3D, 0x00, 0x00, 0x00, 0x00,
            0x75, 0x05,
            0xBA, 0x01, 0x00, 0x00, 0x00,
            0x74, 0x05,
            0xBB, 0xEF, 0xBE, 0xAD, 0xDE
        };

        const auto result =
            wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.completed(),
                     "runs memory, stack, compare, and branch instructions");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::ecx)] ==
                         0x11223344U,
                     "POP restores the earlier value into ECX");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::edx)] == 1U,
                     "executes the non-taken JNZ path");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::ebx)] == 0U,
                     "taken JZ skips the following MOV");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::esp)] == 0x8010U,
                     "keeps CPU ESP synchronized with the guest stack");
        ok &= expect(result.state.eip == code.size(),
                     "finishes at the end of the bounded code buffer");

        std::uint32_t storedValue = 0;
        ok &= expect(memory.read32(0x2000U, storedValue) &&
                         storedValue == 0x11223344U,
                     "writes and reloads data through guest memory");
    }

    {
        Memory32 memory(32U);
        ok &= expect(memory.map(0x3000U, 4U,
                                MemoryPermissions{true, false}),
                     "maps read-only data for interpreter test");
        Stack32 stack(memory, 0x8000U, 8U);
        const std::vector<std::uint8_t> code{
            0xA3, 0x00, 0x30, 0x00, 0x00
        };
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::eax)] = 7U;
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.reason == StopReason::memoryAccessViolation,
                     "denies writes to read-only guest memory");
        ok &= expect(result.state.eip == 0U,
                     "keeps EIP on a failed memory instruction");
    }

    {
        Memory32 memory(32U);
        Stack32 stack(memory, 0x8000U, 8U);
        const std::vector<std::uint8_t> code{
            0xA1, 0x00, 0x30, 0x00, 0x00
        };
        const auto result = wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.reason == StopReason::memoryAccessViolation,
                     "rejects reads from unmapped guest memory");
    }

    {
        Memory32 memory(32U);
        Stack32 stack(memory, 0x8000U, 4U);
        const std::vector<std::uint8_t> code{0x50, 0x50};
        const auto result = wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.reason == StopReason::stackFault,
                     "stops when guest PUSH overflows the stack");
        ok &= expect(result.instructionsExecuted == 1U,
                     "counts only the successful PUSH");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::esp)] == 0x8000U,
                     "reports ESP at the full stack boundary");
    }

    {
        Memory32 memory(32U);
        Stack32 stack(memory, 0x8000U, 8U);
        const std::vector<std::uint8_t> code{0x58};
        const auto result = wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.reason == StopReason::stackFault,
                     "stops when guest POP underflows the stack");
        ok &= expect(result.instructionsExecuted == 0U,
                     "does not count a failed POP");
    }

    {
        Memory32 memory(32U);
        Stack32 stack(memory, 0x8000U, 16U);
        const std::vector<std::uint8_t> code{0x54, 0x58};
        const auto result = wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.completed(), "supports PUSH ESP and POP EAX");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::eax)] == 0x8010U,
                     "PUSH ESP captures the old ESP value");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::esp)] == 0x8010U,
                     "restores ESP after PUSH ESP and POP EAX");
    }

    {
        Memory32 memory(32U);
        Stack32 stack(memory, 0x8000U, 16U);
        const std::vector<std::uint8_t> code{
            0x68, 0x04, 0x80, 0x00, 0x00,
            0x5C
        };
        const auto result = wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.completed(), "supports bounded POP ESP");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::esp)] == 0x8004U,
                     "POP ESP uses the popped guest stack pointer");
    }

    {
        Memory32 memory(32U);
        Stack32 stack(memory, 0x8000U, 8U);
        const std::vector<std::uint8_t> code{
            0xBC, 0x00, 0x90, 0x00, 0x00
        };
        const auto result = wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.reason == StopReason::invalidState,
                     "rejects MOV ESP outside the configured stack");
        ok &= expect(result.state.registers[
                         static_cast<std::size_t>(Register32::esp)] == 0x8008U,
                     "leaves ESP unchanged after invalid MOV ESP");
    }

    {
        Memory32 memory(32U);
        Stack32 stack(memory, 0x8000U, 8U);
        const std::vector<std::uint8_t> code{0xEB, 0x7F};
        const auto result = wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.reason == StopReason::invalidBranch,
                     "rejects a short branch outside the code buffer");
    }

    {
        Memory32 memory(32U);
        Stack32 stack(memory, 0x8000U, 8U);
        const std::vector<std::uint8_t> code{0xEB, 0xFE};
        const auto result =
            wincompat::cpu::run32(code, {}, memory, stack, 3U);
        ok &= expect(result.reason == StopReason::instructionLimit,
                     "bounds an infinite short-jump loop");
        ok &= expect(result.instructionsExecuted == 3U,
                     "never exceeds the instruction budget");
    }

    {
        Memory32 memoryA(32U);
        Memory32 memoryB(32U);
        Stack32 stackA(memoryA, 0x8000U, 8U);
        const std::vector<std::uint8_t> code{0x90};
        const auto result =
            wincompat::cpu::run32(code, {}, memoryB, stackA);
        ok &= expect(result.reason == StopReason::invalidState,
                     "rejects a stack from a different memory object");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
