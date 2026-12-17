#include "wincompat/runtime/GuestApiDispatcher64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>

namespace {

using namespace wincompat::cpu;
using namespace wincompat::runtime;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

bool installCode(Memory64& memory, std::uint64_t base,
                 std::span<const std::uint8_t> code,
                 std::uint64_t mappedSize = 0x100U) {
    if (!memory.map(base, mappedSize,
                    MemoryPermissions64{true, true, false}) ||
        !memory.writeBytes(base, code)) {
        return false;
    }
    return memory.protect(base, mappedSize,
                          MemoryPermissions64{true, false, true});
}

} // namespace

int main() {
    bool ok = true;
    constexpr std::uint64_t codeA = 0x0000000140001000ULL;
    constexpr std::uint64_t codeB = codeA + 0x100U;
    constexpr std::uint64_t stackBase = 0x0000000070000000ULL;

    {
        Memory64 memory(0x4000U);
        constexpr std::array<std::uint8_t, 7U> caller{
            0xE8U, 0xFBU, 0x00U, 0x00U, 0x00U, // call codeB
            0x90U, 0x90U
        };
        constexpr std::array<std::uint8_t, 5U> callee{
            0x48U, 0x83U, 0xC0U, 0x01U, // add rax, 1
            0xC3U
        };
        ok &= expect(installCode(memory, codeA, caller),
                     "installs the primary x64 code region");
        ok &= expect(installCode(memory, codeB, callee),
                     "installs a second x64 code region");
        ok &= expect(memory.map(stackBase, 0x1000U,
                                MemoryPermissions64{true, true, false}),
                     "maps a writable x64 guest stack");

        const std::array<GuestCodeRegion64, 2U> regions{{
            {codeA, caller.size()}, {codeB, callee.size()}
        }};
        CpuState64 state{};
        state.registers[registerIndex(Register64::rsp)] = stackBase + 0x800U;
        GuestApiDispatcher64 dispatcher;
        const auto result = run64WithApiDispatch(
            memory, regions, state, dispatcher, codeA + caller.size());
        ok &= expect(result.completed(),
                     "routes CALL and RET across separate executable regions");
        ok &= expect(result.state.registers[registerIndex(Register64::rax)] == 1U,
                     "preserves guest register state across region handoffs");
        ok &= expect(result.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase + 0x800U,
                     "restores RSP after a cross-region CALL/RET");
    }

    {
        Memory64 memory(0x4000U);
        constexpr std::uint64_t apiThunk = codeA + 0x200U;
        constexpr std::array<std::uint8_t, 6U> caller{
            0xE8U, 0xFBU, 0x01U, 0x00U, 0x00U, // call apiThunk
            0x90U
        };
        ok &= expect(installCode(memory, codeA, caller),
                     "installs code that calls an external API thunk");
        ok &= expect(memory.map(apiThunk, 0x10U,
                                MemoryPermissions64{true, false, true}),
                     "maps an executable API thunk");
        ok &= expect(memory.map(stackBase, 0x1000U,
                                MemoryPermissions64{true, true, false}),
                     "maps the API caller's x64 stack");

        GuestApiDispatcher64 dispatcher;
        ok &= expect(dispatcher.registerHandler(
                         apiThunk,
                         [](CpuState64& state, Memory64&) {
                             state.registers[registerIndex(Register64::rax)] = 42U;
                             return true;
                         }),
                     "registers an explicit x64 API handler");
        CpuState64 state{};
        state.registers[registerIndex(Register64::rsp)] = stackBase + 0x800U;
        const GuestCodeRegion64 region{codeA, caller.size()};
        const auto result = run64WithApiDispatch(
            memory, std::span<const GuestCodeRegion64>(&region, 1U),
            state, dispatcher, codeA + caller.size());
        ok &= expect(result.completed(),
                     "dispatches the API thunk and resumes the caller");
        ok &= expect(result.state.registers[registerIndex(Register64::rax)] == 42U,
                     "returns the API result in RAX");
        ok &= expect(result.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase + 0x800U,
                     "consumes only the x64 return address without callee cleanup");
    }

    {
        Memory64 memory(0x2000U);
        constexpr std::uint64_t apiThunk = codeA + 0x200U;
        constexpr std::array<std::uint8_t, 5U> tailJump{
            0xE9U, 0xFBU, 0x01U, 0x00U, 0x00U // jmp apiThunk
        };
        ok &= expect(installCode(memory, codeA, tailJump),
                     "installs code that tail-jumps to an API thunk");
        ok &= expect(memory.map(apiThunk, 0x10U,
                                MemoryPermissions64{true, false, true}),
                     "maps executable tail-jump API thunk");
        ok &= expect(memory.map(stackBase, 0x1000U,
                                MemoryPermissions64{true, true, false}),
                     "maps stack for tail-jump API thunk");
        GuestApiDispatcher64 dispatcher;
        ok &= expect(dispatcher.registerHandler(
                         apiThunk,
                         [](CpuState64& state, Memory64&) {
                             state.registers[registerIndex(Register64::rax)] = 73U;
                             return true;
                         }),
                     "registers tail-jump API handler");
        CpuState64 state{};
        state.registers[registerIndex(Register64::rsp)] = stackBase + 0x800U;
        ok &= expect(memory.write64(stackBase + 0x800U, codeA + tailJump.size()),
                     "writes the original caller return address");
        const GuestCodeRegion64 region{codeA, tailJump.size()};
        const auto result = run64WithApiDispatch(
            memory, std::span<const GuestCodeRegion64>(&region, 1U),
            state, dispatcher, codeA + tailJump.size());
        ok &= expect(result.completed(),
                     "dispatches a tail-jump API thunk and returns to its caller");
        ok &= expect(result.state.registers[registerIndex(Register64::rax)] == 73U,
                     "preserves the tail-jump API result in RAX");
        ok &= expect(result.state.registers[registerIndex(Register64::rsp)] ==
                         stackBase + 0x808U,
                     "consumes the original return address exactly once");
    }

    {
        Memory64 memory(0x1000U);
        constexpr std::array<std::uint8_t, 5U> jumpOutside{
            0xE9U, 0xFBU, 0x00U, 0x00U, 0x00U
        };
        ok &= expect(installCode(memory, codeA, jumpOutside),
                     "installs code with an out-of-range JMP");
        const GuestCodeRegion64 region{codeA, jumpOutside.size()};
        GuestApiDispatcher64 dispatcher;
        const auto result = run64WithApiDispatch(
            memory, std::span<const GuestCodeRegion64>(&region, 1U),
            {}, dispatcher, codeA + jumpOutside.size());
        ok &= expect(result.reason == StopReason64::invalidBranchTarget,
                     "rejects an external JMP that is not a registered code region");
    }

    {
        Memory64 memory(0x1000U);
        constexpr std::array<std::uint8_t, 1U> nop{0x90U};
        ok &= expect(installCode(memory, codeA, nop),
                     "installs code for region validation");
        const std::array<GuestCodeRegion64, 2U> overlapping{{
            {codeA, 0x80U}, {codeA + 0x40U, 0x40U}
        }};
        GuestApiDispatcher64 dispatcher;
        const auto result = run64WithApiDispatch(
            memory, overlapping, {}, dispatcher, codeA + 0x100U);
        ok &= expect(result.reason == StopReason64::invalidState,
                     "rejects overlapping executable regions");
    }


    {
        Memory64 memory(0x2000U);
        constexpr std::uint64_t apiThunk = codeA + 0x200U;
        constexpr std::array<std::uint8_t, 6U> caller{
            0xE8U, 0xFBU, 0x01U, 0x00U, 0x00U, // call apiThunk
            0x90U
        };
        ok &= expect(installCode(memory, codeA, caller),
                     "installs caller for API yield test");
        ok &= expect(memory.map(apiThunk, 0x10U,
                                MemoryPermissions64{true, false, true}),
                     "maps executable API-yield thunk");
        ok &= expect(memory.map(stackBase, 0x1000U,
                                MemoryPermissions64{true, true, false}),
                     "maps stack for API-yield caller");
        GuestApiDispatcher64 dispatcher;
        ok &= expect(dispatcher.registerYieldHandler(
                         apiThunk,
                         [](CpuState64& state, Memory64&, bool& shouldYield) {
                             state.registers[registerIndex(Register64::rax)] = 0U;
                             shouldYield = true;
                             return true;
                         }),
                     "registers an explicit yield-capable API handler");
        CpuState64 state{};
        state.registers[registerIndex(Register64::rsp)] = stackBase + 0x800U;
        const GuestCodeRegion64 region{codeA, caller.size()};
        const auto result = run64WithApiDispatch(
            memory, std::span<const GuestCodeRegion64>(&region, 1U),
            state, dispatcher, codeA + caller.size());
        ok &= expect(result.reason == StopReason64::apiYielded,
                     "propagates API yield without executing caller continuation");
        ok &= expect(result.state.rip == codeA + 5U &&
                         result.state.registers[registerIndex(Register64::rsp)] ==
                             stackBase + 0x800U,
                     "yield completes the API return boundary and preserves resumable state");
        ok &= expect(result.state.registers[registerIndex(Register64::rax)] == 0U,
                     "preserves the API wait result in RAX across yield");
    }

    {
        GuestApiDispatcher64 dispatcher;
        constexpr std::uint64_t normal = 0x5000U;
        constexpr std::uint64_t yielding = 0x5010U;
        constexpr std::uint64_t exiting = 0x5020U;
        ok &= expect(dispatcher.registerHandler(normal,
            [](CpuState64&, Memory64&) { return true; }),
            "registers handler for unregister test");
        ok &= expect(dispatcher.registerYieldHandler(yielding,
            [](CpuState64&, Memory64&, bool&) { return true; }),
            "registers yield handler for unregister test");
        ok &= expect(dispatcher.registerThreadExitHandler(exiting,
            [](CpuState64&, Memory64&) { return true; }),
            "registers thread-exit handler for unregister test");
        ok &= expect(dispatcher.unregisterHandler(normal) &&
                         !dispatcher.hasHandler(normal),
                     "unregisters a normal handler");
        ok &= expect(dispatcher.unregisterHandler(yielding) &&
                         !dispatcher.hasHandler(yielding),
                     "unregisters a yield handler");
        ok &= expect(dispatcher.unregisterHandler(exiting) &&
                         !dispatcher.hasHandler(exiting),
                     "unregisters both thread-exit handler registrations");
        ok &= expect(!dispatcher.unregisterHandler(exiting),
                     "reports when no dispatcher registration remains");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
