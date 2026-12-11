#include "wincompat/runtime/GuestApiDispatcher.hpp"
#include "wincompat/runtime/Win32Api.hpp"

#include <array>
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

    {
        Memory32 memory(0x10000U);
        Stack32 stack(memory, 0x8000U, 128U);
        const std::vector<std::uint8_t> caller{
            0xE8U, 0xFBU, 0x1FU, 0x00U, 0x00U, // call 0x6000
            0xBBU, 0x02U, 0x00U, 0x00U, 0x00U, // mov ebx,2
            0xC3U                              // ret to sentinel
        };
        const std::vector<std::uint8_t> callee{
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, // mov eax,42
            0xC3U
        };
        ok &= expect(installCode(memory, 0x4000U, caller),
                     "maps the caller executable region");
        ok &= expect(installCode(memory, 0x6000U, callee),
                     "maps the callee executable region");
        ok &= expect(stack.push32(0x7000U),
                     "prepares the cross-region return sentinel");
        const std::array<wincompat::runtime::GuestCodeRegion32, 2> regions{{
            {0x4000U, static_cast<std::uint32_t>(caller.size())},
            {0x6000U, static_cast<std::uint32_t>(callee.size())}
        }};
        GuestApiDispatcher dispatcher;
        const auto result = wincompat::runtime::run32WithApiDispatch(
            memory, stack, regions, {}, dispatcher, 0x7000U);
        ok &= expect(result.completed(),
                     "routes a guest CALL into a second executable region and back");
        ok &= expect(reg(result.state, Register32::eax) == 42U &&
                         reg(result.state, Register32::ebx) == 2U,
                     "preserves CPU state while switching executable regions");
        ok &= expect(stack.stackPointer() == 0x8080U,
                     "restores the stack after a cross-region CALL and RET");
    }

    {
        Memory32 memory(0x10000U);
        Stack32 stack(memory, 0x8000U, 128U);
        const std::vector<std::uint8_t> jumpStub{
            0xE9U, 0xFBU, 0x1FU, 0x00U, 0x00U // jmp 0x6000
        };
        const std::vector<std::uint8_t> target{
            0xB8U, 0x63U, 0x00U, 0x00U, 0x00U, // mov eax,99
            0xC3U
        };
        ok &= expect(installCode(memory, 0x4000U, jumpStub),
                     "maps the cross-region jump stub");
        ok &= expect(installCode(memory, 0x6000U, target),
                     "maps the cross-region jump destination");
        ok &= expect(stack.push32(0x7000U),
                     "prepares the jump test return sentinel");
        const std::array<wincompat::runtime::GuestCodeRegion32, 2> regions{{
            {0x4000U, static_cast<std::uint32_t>(jumpStub.size())},
            {0x6000U, static_cast<std::uint32_t>(target.size())}
        }};
        GuestApiDispatcher dispatcher;
        const auto result = wincompat::runtime::run32WithApiDispatch(
            memory, stack, regions, {}, dispatcher, 0x7000U);
        ok &= expect(result.completed() &&
                         reg(result.state, Register32::eax) == 99U,
                     "routes a relative JMP into another registered executable region");
    }

    {
        Memory32 memory(0x10000U);
        Stack32 stack(memory, 0x8000U, 128U);
        const std::vector<std::uint8_t> caller{
            0xE8U, 0xFBU, 0x0FU, 0x00U, 0x00U, // call 0x5000
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, // skipped mov eax,1
            0xC3U
        };
        const std::vector<std::uint8_t> target{
            0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, // mov eax,42
            0xC3U
        };
        const std::vector<std::uint8_t> thunk{0xC3U};
        ok &= expect(installCode(memory, 0x4000U, caller) &&
                         installCode(memory, 0x5000U, thunk) &&
                         installCode(memory, 0x6000U, target),
                     "maps caller, API thunk, and transfer destination");
        constexpr std::uint32_t exitAddress = 0x7000U;
        ok &= expect(stack.push32(exitAddress),
                     "prepares return continuation for control transfer");
        GuestApiDispatcher dispatcher;
        ok &= expect(
            dispatcher.registerHandler(
                0x5000U, 0U,
                [](CpuState32& state, Memory32&, const Stack32& guestStack) {
                    state.eip = 0x6000U;
                    state.registers[
                        static_cast<std::size_t>(Register32::esp)] =
                        guestStack.stackPointer() + 4U;
                    return true;
                },
                false, false, true),
            "registers an API handler that transfers guest control flow");
        const std::array<wincompat::runtime::GuestCodeRegion32, 2U> regions{{
            {0x4000U, static_cast<std::uint32_t>(caller.size())},
            {0x6000U, static_cast<std::uint32_t>(target.size())}
        }};
        CpuState32 initial{};
        initial.eip = 0x4000U;
        initial.registers[
            static_cast<std::size_t>(Register32::esp)] = stack.stackPointer();
        const auto result = wincompat::runtime::run32WithApiDispatch(
            memory, stack, regions, initial, dispatcher, exitAddress, 100U);
        ok &= expect(
            result.completed() && result.state.eip == exitAddress &&
                reg(result.state, Register32::eax) == 42U &&
                stack.stackPointer() == stack.top(),
            "transfers to a validated target without returning to the API caller");
    }

    {
        Memory32 memory(0x10000U);
        Stack32 stack(memory, 0x8000U, 64U);
        const std::vector<std::uint8_t> code{0xC3U};
        ok &= expect(installCode(memory, 0x4000U, code) &&
                         installCode(memory, 0x5000U, code),
                     "maps code for invalid control-transfer target test");
        ok &= expect(stack.push32(0x4000U) && stack.push32(0x4000U),
                     "prepares an API return address and an extra stack word");
        GuestApiDispatcher dispatcher;
        ok &= expect(
            dispatcher.registerHandler(
                0x5000U, 0U,
                [](CpuState32& state, Memory32&, const Stack32& guestStack) {
                    state.eip = 0x7000U; // deliberately unmapped
                    state.registers[
                        static_cast<std::size_t>(Register32::esp)] =
                        guestStack.stackPointer();
                    return true;
                },
                false, false, true),
            "registers an invalid-target control-transfer handler");
        CpuState32 state{};
        const auto before = stack.stackPointer();
        const auto result = dispatcher.dispatch(0x5000U, state, memory, stack);
        ok &= expect(
            !result.success && stack.stackPointer() == before,
            "rejects non-executable control-transfer targets without moving the stack");
    }

    {
        Memory32 memory(0x10000U);
        Stack32 stack(memory, 0x8000U, 0x100U);
        ok &= expect(
            installCode(memory, 0x4000U, {0xC3U}) &&
                installCode(memory, 0x6000U, {0xC3U}),
            "maps the RtlUnwind caller continuation and target");
        GuestApiDispatcher dispatcher;
        wincompat::runtime::ApiRegistry registry;
        const auto installed =
            wincompat::runtime::registerRtlUnwindWin32Api(
                registry, dispatcher, memory,
                [](CpuState32& state, Memory32& guestMemory, const Stack32& guestStack) {
                    std::uint32_t targetFrame = 1U;
                    static_cast<void>(guestMemory.read32(
                        guestStack.stackPointer() + 4U, targetFrame));
                    state.eip = targetFrame == 0U
                        ? wincompat::runtime::kGuestApiThreadExitAddress
                        : 0x6000U;
                    state.registers[
                        static_cast<std::size_t>(Register32::esp)] =
                        targetFrame == 0U
                            ? guestStack.top()
                            : guestStack.stackPointer() + 20U;
                    state.registers[
                        static_cast<std::size_t>(Register32::eax)] =
                        targetFrame == 0U ? 0x87654321U : 0x12345678U;
                    return true;
                },
                0x7000U);
        wincompat::pe::ImportedSymbol unwindSymbol{};
        unwindSymbol.name = "RtlUnwind";
        const auto kernel32Export =
            registry.resolve("kernel32.dll", unwindSymbol);
        const auto ntdllExport =
            registry.resolve("ntdll.dll", unwindSymbol);

        const bool argumentsPushed =
            stack.push32(0x4444U) && // ReturnValue
            stack.push32(0x3333U) && // ExceptionRecord
            stack.push32(0x2222U) && // TargetIp
            stack.push32(0x1111U) && // TargetFrame
            stack.push32(0x4000U);   // CALL return address
        CpuState32 state{};
        state.eip = installed.thunkBase;
        state.registers[
            static_cast<std::size_t>(Register32::esp)] =
            stack.stackPointer();
        const auto dispatched = installed.success && argumentsPushed
            ? dispatcher.dispatch(
                installed.thunkBase, state, memory, stack)
            : wincompat::runtime::ApiDispatchResult{};

        ok &= expect(
            installed.success && installed.apiCount == 1U &&
                kernel32Export.status ==
                    wincompat::runtime::ApiLookupStatus::found &&
                ntdllExport.status ==
                    wincompat::runtime::ApiLookupStatus::found,
            "registers the RtlUnwind export for the supported system-module names");
        ok &= expect(
            dispatched.success && state.eip == 0x6000U &&
                reg(state, Register32::eax) == 0x12345678U &&
                stack.stackPointer() == stack.top(),
            "dispatches RtlUnwind as a non-returning EIP/ESP control transfer");

        ok &= expect(
            stack.setStackPointer(stack.top()) &&
                stack.push32(0x87654321U) &&
                stack.push32(0U) &&
                stack.push32(0xDEADBEEFU) &&
                stack.push32(0U) &&
                stack.push32(0x4000U),
            "prepares an exit-unwind call with a deliberately ignored TargetIp");
        state = CpuState32{};
        state.eip = installed.thunkBase;
        state.registers[
            static_cast<std::size_t>(Register32::esp)] =
            stack.stackPointer();
        const auto exitDispatched = dispatcher.dispatch(
            installed.thunkBase, state, memory, stack);
        ok &= expect(
            exitDispatched.success &&
                state.eip == wincompat::runtime::kGuestApiThreadExitAddress &&
                reg(state, Register32::eax) == 0x87654321U &&
                stack.stackPointer() == stack.top(),
            "dispatches NULL TargetFrame as a thread exit without validating TargetIp");
    }

    {
        Memory32 memory(0x10000U);
        Stack32 stack(memory, 0x8000U, 0x100U);
        const std::vector<std::uint8_t> caller{
            0xE8U, 0xFBU, 0x2FU, 0x00U, 0x00U,
            0x90U
        };
        const bool codeReady = installCode(memory, 0x4000U, caller);
        GuestApiDispatcher dispatcher;
        wincompat::runtime::ApiRegistry registry;
        const auto installed =
            wincompat::runtime::registerRtlUnwindWin32Api(
                registry, dispatcher, memory,
                [](CpuState32& state, Memory32&, const Stack32& guestStack) {
                    state.eip =
                        wincompat::runtime::kGuestApiThreadExitAddress;
                    state.registers[
                        static_cast<std::size_t>(Register32::esp)] =
                        guestStack.top();
                    state.registers[
                        static_cast<std::size_t>(Register32::eax)] = 77U;
                    return true;
                },
                0x7000U);
        const bool argumentsReady =
            stack.push32(77U) && stack.push32(0U) &&
            stack.push32(0U) && stack.push32(0U);
        CpuState32 initial{};
        initial.eip = 0x4000U;
        initial.registers[
            static_cast<std::size_t>(Register32::esp)] =
            stack.stackPointer();
        const std::array<wincompat::runtime::GuestCodeRegion32, 1U> regions{{
            {0x4000U, static_cast<std::uint32_t>(caller.size())}
        }};
        const auto execution = codeReady && installed.success && argumentsReady
            ? wincompat::runtime::run32WithApiDispatch(
                memory, stack, regions, initial, dispatcher, 0x8000U, 100U)
            : wincompat::cpu::ExecutionResult{};
        ok &= expect(
            execution.completed() &&
                execution.state.eip ==
                    wincompat::runtime::kGuestApiThreadExitAddress &&
                reg(execution.state, Register32::eax) == 77U,
            "ends guest execution cleanly when an API performs exit unwind");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
