#include "wincompat/runtime/GuestProcessExecution64.hpp"

#include <utility>

namespace wincompat::runtime {

GuestProcessExecutionResult64 executeGuestProcess64(
    cpu::Memory64& memory,
    const GuestProcessStartupResult64& startup,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit) {
    GuestProcessExecutionResult64 result{};
    const auto rsp = startup.initialState.registers[
        cpu::registerIndex(cpu::Register64::rsp)];
    if (!startup.success || startup.initialState.rip == 0U ||
        startup.initialState.gsBase == 0U || rsp == 0U ||
        exitAddress == 0U || codeRegions.empty()) {
        result.error = "Guest process startup state is incomplete";
        result.execution.state = startup.initialState;
        result.execution.reason = cpu::StopReason64::invalidState;
        result.execution.error = result.error;
        return result;
    }

    result.execution = run64WithApiDispatch(
        memory, codeRegions, startup.initialState, dispatcher,
        exitAddress, instructionLimit);
    if (!result.execution.completed()) {
        result.error = result.execution.error.empty()
            ? "Guest process execution did not reach its exit sentinel"
            : result.execution.error;
        return result;
    }

    result.success = true;
    result.exitCode = result.execution.state.registers[
        cpu::registerIndex(cpu::Register64::rax)];
    return result;
}

} // namespace wincompat::runtime
