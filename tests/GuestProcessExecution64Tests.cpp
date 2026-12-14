#include "wincompat/runtime/GuestProcessExecution64.hpp"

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
    using namespace wincompat;
    bool ok = true;
    constexpr std::uint64_t codeBase = 0x0000000184000000ULL;
    constexpr std::uint64_t apiThunk = 0x0000000185000000ULL;
    constexpr std::uint64_t tebBase = 0x000000007C300000ULL;
    constexpr std::uint64_t stackBase = 0x000000007D300000ULL;
    constexpr std::uint64_t stackSize = 0x1000U;
    constexpr std::uint64_t exitAddress = 0x000000007E300000ULL;

    cpu::Memory64 memory(0x8000U);
    ok &= expect(memory.map(codeBase, 0x100U, {true, true, false}) &&
                 memory.map(apiThunk, 0x10U, {true, false, true}) &&
                 memory.map(tebBase, 0x1000U, {true, true, false}) &&
                 memory.map(stackBase, stackSize, {true, true, false}),
                 "maps process code, API thunk, TEB, and stack");

    const auto nextInstruction = codeBase + 5U;
    const auto displacement = static_cast<std::int32_t>(
        static_cast<std::int64_t>(apiThunk) -
        static_cast<std::int64_t>(nextInstruction));
    const auto raw = static_cast<std::uint32_t>(displacement);
    const std::array<std::uint8_t, 6U> code{
        0xE8U,
        static_cast<std::uint8_t>(raw & 0xFFU),
        static_cast<std::uint8_t>((raw >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((raw >> 24U) & 0xFFU),
        0xC3U
    };
    ok &= expect(memory.writeBytes(codeBase, code) &&
                 memory.protect(codeBase, 0x100U, {true, false, true}),
                 "installs a guest main that calls an API and returns");

    runtime::GuestProcessStartupResult64 startup{};
    startup.success = true;
    startup.initialState.rip = codeBase;
    startup.initialState.gsBase = tebBase;
    startup.initialState.registers[
        cpu::registerIndex(cpu::Register64::rsp)] =
            stackBase + stackSize - 8U;
    ok &= expect(memory.write64(stackBase + stackSize - 8U, exitAddress),
                 "installs the process return sentinel");

    runtime::GuestApiDispatcher64 dispatcher;
    ok &= expect(dispatcher.registerHandler(
        apiThunk, [](cpu::CpuState64& state, cpu::Memory64&) {
            state.registers[cpu::registerIndex(cpu::Register64::rax)] = 42U;
            return true;
        }), "registers a process API handler");

    const std::array<runtime::GuestCodeRegion64, 1U> regions{{
        {codeBase, code.size()}
    }};
    const auto executed = runtime::executeGuestProcess64(
        memory, startup, regions, dispatcher, exitAddress, 100U);
    ok &= expect(executed.success && executed.exitCode == 42U &&
                 executed.execution.state.rip == exitAddress &&
                 executed.execution.state.gsBase == tebBase,
                 "dispatches guest API calls, completes at the exit sentinel, and preserves the primary TEB GS base");


    // A resumable session must preserve the post-quantum RIP and registers.
    runtime::GuestProcessExecutionSession64 session(startup);
    ok &= expect(session.valid(), "creates a resumable primary execution session");
    const auto firstQuantum = session.runQuantum(
        memory, regions, dispatcher, exitAddress, 1U);
    ok &= expect(firstQuantum.state ==
                     runtime::GuestProcessExecutionState64::yielded &&
                 firstQuantum.execution.reason == cpu::StopReason64::instructionLimit &&
                 session.instructionsExecuted() == 1U,
                 "yields after one instruction while retaining progress");
    const auto secondQuantum = session.runQuantum(
        memory, regions, dispatcher, exitAddress, 1U);
    ok &= expect(secondQuantum.state ==
                     runtime::GuestProcessExecutionState64::completed &&
                 secondQuantum.exitCode == 42U &&
                 session.cpuState().gsBase == tebBase &&
                 session.instructionsExecuted() == 2U,
                 "resumes the primary context and completes with its GS base intact");

    const auto invalid = runtime::executeGuestProcess64(
        memory, runtime::GuestProcessStartupResult64{}, regions,
        dispatcher, exitAddress, 100U);
    ok &= expect(!invalid.success &&
                 invalid.execution.reason == cpu::StopReason64::invalidState,
                 "rejects an incomplete startup state");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
