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
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

std::uint32_t reg(const CpuState32& state, Register32 value) {
    return state.registers[static_cast<std::size_t>(value)];
}

} // namespace

int main() {
    bool ok = true;

    {
        const std::vector<std::uint8_t> code{
            0xB8, 10, 0, 0, 0, // mov eax, 10
            0xB9, 3, 0, 0, 0,  // mov ecx, 3
            0x03, 0xC1,        // add eax, ecx
            0x2B, 0xC8,        // sub ecx, eax
            0x33, 0xC9,        // xor ecx, ecx
            0x89, 0xC3          // mov ebx, eax
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(),
                     "supports ModRM register-to-register operations");
        ok &= expect(reg(result.state, Register32::eax) == 13U,
                     "ADD r32,r/m32 updates the destination register");
        ok &= expect(reg(result.state, Register32::ecx) == 0U,
                     "XOR r32,r/m32 clears the destination");
        ok &= expect(reg(result.state, Register32::ebx) == 13U,
                     "MOV r/m32,r32 copies a register");
    }

    {
        Memory32 memory(256U);
        ok &= expect(memory.map(0x2000U, 128U), "maps ModRM data memory");
        Stack32 stack(memory, 0x8000U, 32U);
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::ebx)] = 0x2000U;
        initial.registers[static_cast<std::size_t>(Register32::esi)] = 4U;
        const std::vector<std::uint8_t> code{
            0xB8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
            0x89, 0x43, 0x08,             // mov [ebx+8], eax
            0x8B, 0x4B, 0x08,             // mov ecx, [ebx+8]
            0x89, 0x44, 0x73, 0x04,       // mov [ebx+esi*2+4], eax
            0x8B, 0x54, 0x73, 0x04        // mov edx, [ebx+esi*2+4]
        };
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.completed(),
                     "supports base+displacement and SIB addressing");
        ok &= expect(reg(result.state, Register32::ecx) == 0x12345678U,
                     "loads memory through base register and disp8");
        ok &= expect(reg(result.state, Register32::edx) == 0x12345678U,
                     "loads memory through SIB scaled-index addressing");
    }

    {
        Memory32 memory(128U);
        ok &= expect(memory.map(0x3000U, 32U), "maps absolute addressing data");
        Stack32 stack(memory, 0x8000U, 16U);
        const std::vector<std::uint8_t> code{
            0xB8, 0xEF, 0xBE, 0xAD, 0xDE, // mov eax, 0xDEADBEEF
            0x89, 0x05, 0x10, 0x30, 0, 0, // mov [0x3010], eax
            0x8B, 0x0D, 0x10, 0x30, 0, 0  // mov ecx, [0x3010]
        };
        const auto result = wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.completed(),
                     "supports absolute disp32 ModRM addressing");
        ok &= expect(reg(result.state, Register32::ecx) == 0xDEADBEEFU,
                     "reads back an absolute memory operand");
    }

    {
        Memory32 memory(64U);
        ok &= expect(memory.map(0x4000U, 32U), "maps logic data memory");
        Stack32 stack(memory, 0x8000U, 16U);
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::ebx)] = 0x4000U;
        initial.registers[static_cast<std::size_t>(Register32::eax)] =
            0xF0F00F0FU;
        const std::vector<std::uint8_t> code{
            0x89, 0x03, // mov [ebx], eax
            0xB9, 0xFF, 0x00, 0x00, 0x00,
            0x21, 0x0B, // and [ebx], ecx
            0x8B, 0x13, // mov edx, [ebx]
            0x0B, 0xC1, // or eax, ecx
            0x31, 0xC9  // xor ecx, ecx
        };
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.completed(), "supports AND/OR/XOR ModRM forms");
        ok &= expect(reg(result.state, Register32::edx) == 0x0000000FU,
                     "AND updates a memory destination");
        ok &= expect(reg(result.state, Register32::eax) == 0xF0F00FFFU,
                     "OR updates a register destination");
        ok &= expect(reg(result.state, Register32::ecx) == 0U,
                     "XOR can clear a source/destination register");
        ok &= expect((result.state.eflags & wincompat::cpu::flags::zero) != 0U,
                     "logical operations update the zero flag");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 5, 0, 0, 0,
            0xB9, 5, 0, 0, 0,
            0x39, 0xC8,             // cmp eax, ecx
            0x74, 0x05,             // jz skip mov ebx
            0xBB, 1, 0, 0, 0,
            0xBB, 2, 0, 0, 0
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(), "supports conditional short branches");
        ok &= expect(reg(result.state, Register32::ebx) == 2U,
                     "JZ takes the comparison-equal path");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 1, 0, 0, 0,
            0x3D, 2, 0, 0, 0, // cmp eax, 2 (carry set)
            0x72, 0x05,        // jb skip mov ebx
            0xBB, 1, 0, 0, 0,
            0xBB, 2, 0, 0, 0
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(), "supports carry-based Jcc");
        ok &= expect(reg(result.state, Register32::ebx) == 2U,
                     "JB branches when carry is set");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 1, 0, 0, 0,
            0x3D, 1, 0, 0, 0,
            0x0F, 0x84, 5, 0, 0, 0, // near JZ skip mov ebx
            0xBB, 1, 0, 0, 0,
            0xBB, 2, 0, 0, 0
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(), "supports near conditional branches");
        ok &= expect(reg(result.state, Register32::ebx) == 2U,
                     "near JZ selects the equal path");
    }

    {
        Memory32 memory(64U);
        ok &= expect(memory.map(0x5000U, 8U,
                                MemoryPermissions{true, false}),
                     "maps read-only memory");
        Stack32 stack(memory, 0x8000U, 16U);
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::ebx)] = 0x5000U;
        const std::vector<std::uint8_t> code{0x89, 0x03};
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.reason == StopReason::memoryAccessViolation,
                     "denies a ModRM write to read-only memory");
        ok &= expect(
            result.memoryFault.has_value() &&
                result.memoryFault->instructionAddress == 0U &&
                result.memoryFault->faultAddress == 0x5000U &&
                result.memoryFault->access ==
                    wincompat::cpu::MemoryAccessKind32::write &&
                !result.memoryFault->addressOverflow,
            "records the instruction, target address and write access kind");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 16U);
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::ebx)] =
            0x6000U;
        const std::vector<std::uint8_t> code{0x8B, 0x03}; // mov eax, [ebx]
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(
            result.reason == StopReason::memoryAccessViolation &&
                result.memoryFault.has_value() &&
                result.memoryFault->faultAddress == 0x6000U &&
                result.memoryFault->access ==
                    wincompat::cpu::MemoryAccessKind32::read,
            "records the address and read access kind for a denied load");
    }

    {
        Memory32 memory(64U);
        ok &= expect(
            memory.map(0x1000U, 8U,
                       MemoryPermissions{true, true, false}),
            "maps non-executable instruction memory");
        Stack32 stack(memory, 0x8000U, 16U);
        const auto result = wincompat::cpu::run32FromMemory(
            memory, stack, 0x1000U, 8U);
        ok &= expect(
            result.reason == StopReason::memoryAccessViolation &&
                result.memoryFault.has_value() &&
                result.memoryFault->instructionAddress == 0x1000U &&
                result.memoryFault->faultAddress == 0x1000U &&
                result.memoryFault->access ==
                    wincompat::cpu::MemoryAccessKind32::execute,
            "records instruction-fetch faults as execute accesses");
    }

    {
        Memory32 memory(128U);
        ok &= expect(memory.map(0x3000U, 32U),
                     "maps memory for no-base SIB addressing");
        Stack32 stack(memory, 0x8000U, 16U);
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::esi)] = 2U;
        const std::vector<std::uint8_t> code{
            0xB8, 0x78, 0x56, 0x34, 0x12,
            0x89, 0x04, 0xB5, 0x00, 0x30, 0x00, 0x00,
            0x8B, 0x0C, 0xB5, 0x00, 0x30, 0x00, 0x00
        };
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.completed(),
                     "supports SIB with no base register");
        ok &= expect(reg(result.state, Register32::ecx) == 0x12345678U,
                     "combines absolute SIB displacement and scaled index");
    }

    {
        const std::vector<std::uint8_t> code{
            0xB8, 1, 0, 0, 0,
            0x3D, 2, 0, 0, 0,
            0x7E, 0x05,
            0xBB, 1, 0, 0, 0,
            0xBB, 2, 0, 0, 0
        };
        const auto result = wincompat::cpu::run32(code);
        ok &= expect(result.completed(),
                     "supports signed less-or-equal conditional branches");
        ok &= expect(reg(result.state, Register32::ebx) == 2U,
                     "JLE branches when signed comparison is less");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 16U);
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::ebx)] =
            0xFFFFFFFCU;
        const std::vector<std::uint8_t> code{
            0x8B, 0x43, 0x08 // mov eax, [ebx+8] -> 32-bit address overflow
        };
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.reason == StopReason::memoryAccessViolation,
                     "rejects effective addresses that overflow 32 bits");
        ok &= expect(
            result.memoryFault.has_value() &&
                result.memoryFault->addressOverflow &&
                result.memoryFault->faultAddress == 0xFFFFFFFFU &&
                result.memoryFault->access ==
                    wincompat::cpu::MemoryAccessKind32::read,
            "marks 32-bit effective-address overflow in fault metadata");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 16U);
        const std::vector<std::uint8_t> truncatedModRm{0x01};
        const auto a = wincompat::cpu::run32(
            truncatedModRm, {}, memory, stack);
        ok &= expect(a.reason == StopReason::truncatedInstruction,
                     "detects missing ModRM byte");

        const std::vector<std::uint8_t> truncatedSib{0x01, 0x04};
        const auto b = wincompat::cpu::run32(
            truncatedSib, {}, memory, stack);
        ok &= expect(b.reason == StopReason::truncatedInstruction,
                     "detects missing SIB byte");
    }

    {
        constexpr std::uint32_t tebAddress = 0x6000U;
        Memory32 memory(8192U);
        ok &= expect(memory.map(
                         tebAddress, 0x1000U,
                         MemoryPermissions{true, true, false}),
                     "maps a non-executable guest TEB page");
        constexpr std::uint32_t lastErrorValue = 0x12345678U;
        ok &= expect(memory.write32(
                         tebAddress + 0x34U, lastErrorValue),
                     "writes a LastErrorValue field into the guest TEB");
        Stack32 stack(memory, 0x8000U, 32U);
        CpuState32 initial{};
        initial.fsBase = tebAddress;
        const std::vector<std::uint8_t> code{
            0x64U, 0xA1U, 0x34U, 0x00U, 0x00U, 0x00U, // mov eax, fs:[0x34]
            0x64U, 0x8BU, 0x0DU, 0x34U, 0x00U, 0x00U, 0x00U // mov ecx, fs:[0x34]
        };
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.completed(),
                     "supports FS-prefixed absolute and ModRM memory operands");
        ok &= expect(reg(result.state, Register32::eax) == lastErrorValue &&
                         reg(result.state, Register32::ecx) == lastErrorValue,
                     "reads the guest TEB LastErrorValue through FS:[0x34]");
    }

    {
        Memory32 memory(8192U);
        Stack32 stack(memory, 0x8000U, 32U);
        CpuState32 initial{};
        initial.fsBase = 0xFFFFFFF0U;
        const std::vector<std::uint8_t> code{
            0x64U, 0xA1U, 0x34U, 0x00U, 0x00U, 0x00U
        };
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.reason == StopReason::memoryAccessViolation,
                     "rejects FS-relative addresses that overflow 32 bits");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 16U);
        const std::vector<std::uint8_t> truncatedFsPrefix{0x64U};
        const auto result =
            wincompat::cpu::run32(truncatedFsPrefix, {}, memory, stack);
        ok &= expect(result.reason == StopReason::truncatedInstruction,
                     "rejects a truncated FS segment override prefix");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 16U);
        const std::vector<std::uint8_t> loop{0xEB, 0xFE};
        const auto result =
            wincompat::cpu::run32(loop, {}, memory, stack, 4U);
        ok &= expect(result.reason == StopReason::instructionLimit,
                     "bounds short-jump loops");
        ok &= expect(result.instructionsExecuted == 4U,
                     "never exceeds the instruction budget");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 16U);
        const std::vector<std::uint8_t> code{
            0x6AU, 0x7FU, // push +127 (sign-extended imm8)
            0x5BU,        // pop ebx
            0x6AU, 0x80U, // push -128 (sign-extended imm8)
            0x58U         // pop eax
        };
        const auto result =
            wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.completed(),
                     "supports PUSH sign-extended imm8");
        ok &= expect(reg(result.state, Register32::ebx) == 127U,
                     "PUSH imm8 preserves positive values");
        ok &= expect(reg(result.state, Register32::eax) == 0xFFFFFF80U,
                     "PUSH imm8 sign-extends negative values to 32 bits");
        ok &= expect(reg(result.state, Register32::esp) == stack.stackPointer(),
                     "PUSH imm8 and POP keep ESP synchronized");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 16U);
        const std::vector<std::uint8_t> code{0x6AU};
        const auto result =
            wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.reason == StopReason::truncatedInstruction,
                     "rejects a truncated PUSH imm8");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 4U);
        const std::vector<std::uint8_t> code{
            0x6AU, 0x01U,
            0x6AU, 0x02U
        };
        const auto result =
            wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.reason == StopReason::stackFault,
                     "rejects PUSH imm8 when the guest stack is full");
        ok &= expect(result.instructionsExecuted == 1U,
                     "does not count a failed PUSH imm8");
    }

    {
        Memory32 memory(128U);
        Stack32 stack(memory, 0x8000U, 64U);
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::eax)] =
            0x11111111U;
        initial.registers[static_cast<std::size_t>(Register32::ecx)] =
            0x22222222U;
        initial.registers[static_cast<std::size_t>(Register32::edx)] =
            0x33333333U;
        initial.registers[static_cast<std::size_t>(Register32::ebx)] =
            0x44444444U;
        initial.registers[static_cast<std::size_t>(Register32::ebp)] =
            0x55555555U;
        initial.registers[static_cast<std::size_t>(Register32::esi)] =
            0x66666666U;
        initial.registers[static_cast<std::size_t>(Register32::edi)] =
            0x77777777U;
        const auto originalEsp = stack.stackPointer();
        const std::vector<std::uint8_t> code{
            0x60U,                                      // pushad
            0xB8U, 0U, 0U, 0U, 0U,                    // mov eax,0
            0xB9U, 0U, 0U, 0U, 0U,                    // mov ecx,0
            0xBAU, 0U, 0U, 0U, 0U,                    // mov edx,0
            0xBBU, 0U, 0U, 0U, 0U,                    // mov ebx,0
            0xBDU, 0U, 0U, 0U, 0U,                    // mov ebp,0
            0xBEU, 0U, 0U, 0U, 0U,                    // mov esi,0
            0xBFU, 0U, 0U, 0U, 0U,                    // mov edi,0
            0x61U                                      // popad
        };
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.completed(),
                     "supports PUSHAD and POPAD");
        ok &= expect(reg(result.state, Register32::eax) == 0x11111111U &&
                         reg(result.state, Register32::ecx) == 0x22222222U &&
                         reg(result.state, Register32::edx) == 0x33333333U &&
                         reg(result.state, Register32::ebx) == 0x44444444U &&
                         reg(result.state, Register32::ebp) == 0x55555555U &&
                         reg(result.state, Register32::esi) == 0x66666666U &&
                         reg(result.state, Register32::edi) == 0x77777777U,
                     "POPAD restores the saved general-purpose registers");
        ok &= expect(reg(result.state, Register32::esp) == originalEsp &&
                         stack.stackPointer() == originalEsp,
                     "POPAD skips the saved ESP slot and restores stack depth");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 32U);
        const auto frameAddress = stack.stackPointer() - 8U;
        constexpr std::uint32_t savedFramePointer = 0x12345678U;
        ok &= expect(memory.write32(frameAddress, savedFramePointer),
                     "writes a saved EBP value into the guest stack frame");
        CpuState32 initial{};
        initial.registers[static_cast<std::size_t>(Register32::ebp)] =
            frameAddress;
        const std::vector<std::uint8_t> code{0xC9U}; // leave
        const auto result =
            wincompat::cpu::run32(code, initial, memory, stack);
        ok &= expect(result.completed(), "supports LEAVE");
        ok &= expect(reg(result.state, Register32::ebp) == savedFramePointer,
                     "LEAVE restores the caller frame pointer");
        ok &= expect(reg(result.state, Register32::esp) == frameAddress + 4U &&
                         stack.stackPointer() == frameAddress + 4U,
                     "LEAVE moves ESP to EBP and pops the saved frame pointer");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
