#include "wincompat/runtime/GuestApiDispatcher.hpp"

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
using wincompat::runtime::GuestApiDispatcher;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

std::uint32_t reg(const CpuState32& state, Register32 value) {
    return state.registers[static_cast<std::size_t>(value)];
}

bool installCode(Memory32& memory,
                 std::uint32_t base,
                 const std::vector<std::uint8_t>& code) {
    if (!memory.map(base, static_cast<std::uint32_t>(code.size()),
                    MemoryPermissions{true, true, false})) {
        return false;
    }
    if (!memory.writeBytes(base, code)) {
        return false;
    }
    return memory.protect(base, static_cast<std::uint32_t>(code.size()),
                          MemoryPermissions{true, false, true});
}

} // namespace

int main() {
    bool ok = true;

    {
        Memory32 memory(512U);
        Stack32 stack(memory, 0x8000U, 64U);
        const std::vector<std::uint8_t> code{
            0xB8, 1, 0, 0, 0,      // mov eax, 1
            0xE8, 7, 0, 0, 0,      // call +7 (function at offset 17)
            0xBB, 2, 0, 0, 0,      // mov ebx, 2
            0xEB, 6,               // jump over the function body
            0x05, 3, 0, 0, 0,      // add eax, 3
            0xC3                   // ret
        };
        const auto result =
            wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.completed(), "executes direct CALL and RET");
        ok &= expect(reg(result.state, Register32::eax) == 4U,
                     "returns from a called guest function");
        ok &= expect(reg(result.state, Register32::ebx) == 2U,
                     "resumes the caller after RET");
        ok &= expect(stack.stackPointer() == 0x8040U,
                     "CALL/RET restores the original stack pointer");
    }

    {
        Memory32 memory(512U);
        Stack32 stack(memory, 0x8000U, 64U);
        const std::vector<std::uint8_t> code{
            0xE8, 7, 0, 0, 0,      // call +7 (function at offset 12)
            0xB8, 42, 0, 0, 0,     // mov eax, 42 after return
            0xEB, 3,               // skip the function body
            0xC2, 4, 0             // ret 4
        };
        ok &= expect(stack.push32(0x12345678U),
                     "prepares one stdcall argument");
        const auto result =
            wincompat::cpu::run32(code, {}, memory, stack);
        ok &= expect(result.completed(),
                     "executes RET imm16 with stack cleanup");
        ok &= expect(stack.stackPointer() == 0x8040U,
                     "RET imm16 removes the return address and one argument");
    }

    {
        Memory32 memory(1024U);
        Stack32 stack(memory, 0x8000U, 128U);
        const std::vector<std::uint8_t> code{
            0xFF, 0x15, 0x00, 0x30, 0x00, 0x00, // call dword ptr [0x3000]
            0x89, 0xC3,                         // mov ebx, eax
            0x90
        };
        ok &= expect(installCode(memory, 0x4000U, code),
                     "maps executable guest code");
        ok &= expect(memory.map(0x3000U, 4U,
                                MemoryPermissions{true, true, false}),
                     "maps guest IAT memory");
        ok &= expect(memory.write32(0x3000U, 0x7000U),
                     "writes a guest API thunk address to the IAT");
        ok &= expect(memory.protect(0x3000U, 4U,
                                    MemoryPermissions{true, false, false}),
                     "protects the IAT as read-only");
        ok &= expect(memory.map(0x7000U, 16U,
                                MemoryPermissions{true, false, true}),
                     "maps the executable API thunk page");
        ok &= expect(stack.push32(41U),
                     "prepares an API argument on the guest stack");

        GuestApiDispatcher dispatcher;
        ok &= expect(dispatcher.registerHandler(
                         0x7000U, 4U,
                         [](CpuState32& state, Memory32& guestMemory,
                            const Stack32& guestStack) {
                             std::uint32_t argument = 0U;
                             const auto argumentAddress =
                                 guestStack.stackPointer() + 4U;
                             if (!guestMemory.read32(argumentAddress, argument)) {
                                 return false;
                             }
                             state.registers[
                                 static_cast<std::size_t>(Register32::eax)] =
                                 argument + 1U;
                             return true;
                         }),
                     "registers a stdcall-style guest API handler");

        const auto result = wincompat::runtime::run32WithApiDispatch(
            memory, stack, 0x4000U,
            static_cast<std::uint32_t>(code.size()), {}, dispatcher);
        ok &= expect(result.completed(),
                     "dispatches the external API call and resumes the guest");
        ok &= expect(reg(result.state, Register32::eax) == 42U &&
                         reg(result.state, Register32::ebx) == 42U,
                     "returns the API result through EAX");
        ok &= expect(stack.stackPointer() == 0x8080U,
                     "dispatcher applies the registered stdcall stack cleanup");
        ok &= expect(!memory.write32(0x3000U, 0U),
                     "keeps the IAT read-only after API dispatch");
    }

    {
        Memory32 memory(512U);
        Stack32 stack(memory, 0x8000U, 64U);
        const std::vector<std::uint8_t> code{
            0xFF, 0x15, 0x00, 0x30, 0x00, 0x00,
            0x90
        };
        ok &= expect(installCode(memory, 0x4000U, code),
                     "maps code for unresolved API test");
        ok &= expect(memory.map(0x3000U, 4U), "maps IAT for unresolved API");
        ok &= expect(memory.write32(0x3000U, 0x7000U),
                     "writes unresolved thunk address");
        ok &= expect(memory.map(0x7000U, 16U,
                                MemoryPermissions{true, false, true}),
                     "maps unresolved executable thunk");
        GuestApiDispatcher dispatcher;
        const auto result = wincompat::runtime::run32WithApiDispatch(
            memory, stack, 0x4000U,
            static_cast<std::uint32_t>(code.size()), {}, dispatcher);
        ok &= expect(result.reason == StopReason::apiDispatchFailed,
                     "refuses to execute an unregistered external thunk");
    }

    {
        Memory32 memory(128U);
        Stack32 stack(memory, 0x8000U, 32U);
        const std::vector<std::uint8_t> code{0x90U};
        ok &= expect(memory.map(0x4000U, 1U,
                                MemoryPermissions{true, true, false}),
                     "maps non-executable code bytes");
        ok &= expect(memory.write8(0x4000U, code[0]),
                     "writes non-executable code bytes");
        const auto result = wincompat::cpu::run32FromMemory(
            memory, stack, 0x4000U, 1U);
        ok &= expect(result.reason == StopReason::memoryAccessViolation,
                     "rejects instruction fetch from non-executable memory");
    }

    {
        Memory32 memory(128U);
        Stack32 stack(memory, 0x8000U, 32U);
        const std::vector<std::uint8_t> code{0xE8U, 0x00U, 0x00U, 0x00U, 0x00U};
        ok &= expect(installCode(memory, 0x4000U, code),
                     "maps code for external call reporting");
        const auto result = wincompat::cpu::run32FromMemory(
            memory, stack, 0x4000U,
            static_cast<std::uint32_t>(code.size()));
        ok &= expect(result.reason == StopReason::externalCall,
                     "reports an external CALL target to the runtime");
        ok &= expect(result.state.eip == 0x4005U,
                     "preserves the external guest CALL target");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
