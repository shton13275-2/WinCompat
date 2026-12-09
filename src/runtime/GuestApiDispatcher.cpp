#include "wincompat/runtime/GuestApiDispatcher.hpp"

#include <cstdint>
#include <limits>
#include <utility>

namespace wincompat::runtime {

bool GuestApiDispatcher::registerHandler(
    std::uint32_t guestAddress,
    std::uint32_t stackCleanupBytes,
    GuestApiHandler handler) {
    constexpr std::uint32_t kMaximumStackCleanup = 4096U;
    if (guestAddress == 0U || !handler ||
        stackCleanupBytes > kMaximumStackCleanup ||
        (stackCleanupBytes % 4U) != 0U) {
        return false;
    }

    return handlers_.emplace(
        guestAddress,
        Registration{stackCleanupBytes, std::move(handler)}).second;
}

bool GuestApiDispatcher::hasHandler(
    std::uint32_t guestAddress) const noexcept {
    return handlers_.find(guestAddress) != handlers_.end();
}

ApiDispatchResult GuestApiDispatcher::dispatch(
    std::uint32_t guestAddress,
    cpu::CpuState32& state,
    cpu::Memory32& memory,
    cpu::Stack32& stack) const {
    const auto found = handlers_.find(guestAddress);
    if (found == handlers_.end()) {
        return ApiDispatchResult{false, "No guest API handler is registered"};
    }
    if (!memory.canExecute(guestAddress, 1U)) {
        return ApiDispatchResult{false, "Guest API thunk is not executable"};
    }
    if (!stack.valid() || !stack.usesMemory(memory)) {
        return ApiDispatchResult{false, "Guest API dispatcher received an invalid stack"};
    }

    const auto originalStackPointer = stack.stackPointer();
    std::uint32_t returnAddress = 0U;
    if (!memory.read32(originalStackPointer, returnAddress) ||
        !memory.canExecute(returnAddress, 1U)) {
        return ApiDispatchResult{
            false, "Guest API call has no valid executable return address"
        };
    }

    bool handlerSucceeded = false;
    try {
        handlerSucceeded =
            found->second.handler(state, memory, stack);
    } catch (...) {
        return ApiDispatchResult{false, "Guest API handler raised an exception"};
    }
    if (!handlerSucceeded) {
        return ApiDispatchResult{false, "Guest API handler reported failure"};
    }
    if (stack.stackPointer() != originalStackPointer) {
        return ApiDispatchResult{
            false, "Guest API handler changed the stack pointer unexpectedly"
        };
    }

    std::uint32_t poppedReturnAddress = 0U;
    if (!stack.pop32(poppedReturnAddress) ||
        poppedReturnAddress != returnAddress) {
        return ApiDispatchResult{false, "Could not consume the guest CALL return address"};
    }

    const auto adjustedStackPointer =
        static_cast<std::uint64_t>(stack.stackPointer()) +
        found->second.stackCleanupBytes;
    if (adjustedStackPointer > std::numeric_limits<std::uint32_t>::max() ||
        !stack.setStackPointer(
            static_cast<std::uint32_t>(adjustedStackPointer))) {
        return ApiDispatchResult{false, "Guest API stack cleanup exceeds the configured stack"};
    }

    state.registers[static_cast<std::size_t>(cpu::Register32::esp)] =
        stack.stackPointer();
    state.eip = returnAddress;
    return ApiDispatchResult{true, {}};
}

cpu::ExecutionResult run32WithApiDispatch(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    std::uint32_t codeBase,
    std::uint32_t codeSize,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit) {
    const auto codeEnd =
        static_cast<std::uint64_t>(codeBase) + codeSize;
    if (codeSize == 0U ||
        codeEnd > std::numeric_limits<std::uint32_t>::max()) {
        cpu::ExecutionResult result{};
        result.state = initialState;
        result.reason = cpu::StopReason::invalidState;
        result.error = "Executable guest code range is invalid";
        return result;
    }
    if (initialState.eip == 0U) {
        initialState.eip = codeBase;
    }

    std::uint64_t totalInstructions = 0U;
    auto state = initialState;
    while (true) {
        if (totalInstructions >= instructionLimit) {
            cpu::ExecutionResult result{};
            result.state = state;
            result.reason = cpu::StopReason::instructionLimit;
            result.instructionsExecuted = totalInstructions;
            result.error = "Instruction budget exhausted";
            return result;
        }

        auto result = cpu::run32FromMemory(
            memory, stack, codeBase, codeSize, state,
            instructionLimit - totalInstructions);
        totalInstructions += result.instructionsExecuted;
        result.instructionsExecuted = totalInstructions;

        if (result.reason == cpu::StopReason::externalCall) {
            const auto dispatched = dispatcher.dispatch(
                result.state.eip, result.state, memory, stack);
            if (!dispatched.success) {
                result.reason = cpu::StopReason::apiDispatchFailed;
                result.error = dispatched.error;
                return result;
            }
            state = result.state;
            continue;
        }

        if (result.reason != cpu::StopReason::completed) {
            return result;
        }

        if (result.state.eip != codeEnd) {
            result.reason = cpu::StopReason::invalidBranch;
            result.error =
                "Guest control flow left the executable region without a registered CALL";
            return result;
        }
        return result;
    }
}

} // namespace wincompat::runtime
