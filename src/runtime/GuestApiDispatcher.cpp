#include "wincompat/runtime/GuestApiDispatcher.hpp"

#include <cstdint>
#include <limits>
#include <utility>

namespace wincompat::runtime {

bool GuestApiDispatcher::registerHandler(
    std::uint32_t guestAddress,
    std::uint32_t stackCleanupBytes,
    GuestApiHandler handler,
    bool terminatesThread,
    bool terminatesProcess,
    bool allowsControlTransfer) {
    constexpr std::uint32_t kMaximumStackCleanup = 4096U;
    if (guestAddress == 0U || !handler ||
        stackCleanupBytes > kMaximumStackCleanup ||
        (stackCleanupBytes % 4U) != 0U ||
        (allowsControlTransfer &&
         (stackCleanupBytes != 0U || terminatesProcess))) {
        return false;
    }

    return handlers_.emplace(
        guestAddress,
        Registration{stackCleanupBytes, std::move(handler),
                     terminatesThread, terminatesProcess,
                     allowsControlTransfer}).second;
}

bool GuestApiDispatcher::hasHandler(
    std::uint32_t guestAddress) const noexcept {
    return handlers_.find(guestAddress) != handlers_.end();
}

bool GuestApiDispatcher::processTerminationRequested() const noexcept {
    return processTerminationRequested_;
}

std::uint32_t GuestApiDispatcher::processExitCode() const noexcept {
    return processExitCode_;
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

    if (found->second.allowsControlTransfer) {
        const bool exitsThread = found->second.terminatesThread &&
            state.eip == kGuestApiThreadExitAddress;
        const auto targetEsp = state.registers[
            static_cast<std::size_t>(cpu::Register32::esp)];
        if (!exitsThread && !memory.canExecute(state.eip, 1U)) {
            return ApiDispatchResult{
                false, "Guest API control-transfer target is not executable"};
        }
        if (targetEsp < stack.base() || targetEsp > stack.top() ||
            (targetEsp & 3U) != 0U ||
            !stack.setStackPointer(targetEsp)) {
            return ApiDispatchResult{
                false, "Guest API control-transfer stack pointer is outside the active stack"};
        }
        state.registers[static_cast<std::size_t>(cpu::Register32::esp)] =
            stack.stackPointer();
        return ApiDispatchResult{true, {}};
    }

    // ExitProcess/TerminateProcess handlers opt in and move EIP to the
    // process terminal address. The guest CALL must not return to its caller.
    if (found->second.terminatesProcess &&
        state.eip == kGuestApiProcessExitAddress) {
        processTerminationRequested_ = true;
        processExitCode_ = state.registers[
            static_cast<std::size_t>(cpu::Register32::edx)];
        state.registers[static_cast<std::size_t>(cpu::Register32::esp)] =
            stack.stackPointer();
        return ApiDispatchResult{true, {}};
    }

    // ExitThread handlers opt in and move EIP to the scheduler's terminal
    // address. In that case the guest CALL must not return to its caller.
    if (found->second.terminatesThread &&
        state.eip == kGuestApiThreadExitAddress) {
        state.registers[static_cast<std::size_t>(cpu::Register32::esp)] =
            stack.stackPointer();
        return ApiDispatchResult{true, {}};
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
    std::span<const GuestCodeRegion32> codeRegions,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint32_t exitAddress,
    std::uint64_t instructionLimit) {
    const auto failure = [](cpu::CpuState32 state,
                            cpu::StopReason reason,
                            std::uint64_t executed,
                            std::string message) {
        cpu::ExecutionResult result{};
        result.state = state;
        result.reason = reason;
        result.instructionsExecuted = executed;
        result.error = std::move(message);
        return result;
    };

    if (codeRegions.empty() || codeRegions.size() > 4096U ||
        !stack.valid() || !stack.usesMemory(memory)) {
        return failure(initialState, cpu::StopReason::invalidState, 0U,
                       "Executable guest region list or stack is invalid");
    }

    for (std::size_t index = 0U; index < codeRegions.size(); ++index) {
        const auto& region = codeRegions[index];
        const auto end = static_cast<std::uint64_t>(region.base) + region.size;
        if (region.size == 0U ||
            end > std::numeric_limits<std::uint32_t>::max() ||
            !memory.canExecute(region.base, region.size)) {
            return failure(initialState, cpu::StopReason::memoryAccessViolation,
                           0U, "A guest code region is not mapped executable memory");
        }
        for (std::size_t other = 0U; other < index; ++other) {
            const auto& previous = codeRegions[other];
            const auto previousEnd =
                static_cast<std::uint64_t>(previous.base) + previous.size;
            if (static_cast<std::uint64_t>(region.base) < previousEnd &&
                static_cast<std::uint64_t>(previous.base) < end) {
                return failure(initialState, cpu::StopReason::invalidState,
                               0U, "Guest executable regions overlap");
            }
        }
    }

    const auto findRegion = [&codeRegions](std::uint32_t address)
        -> const GuestCodeRegion32* {
        for (const auto& region : codeRegions) {
            const auto end =
                static_cast<std::uint64_t>(region.base) + region.size;
            if (address >= region.base &&
                static_cast<std::uint64_t>(address) < end) {
                return &region;
            }
        }
        return nullptr;
    };

    if (initialState.eip == 0U) {
        initialState.eip = codeRegions.front().base;
    }
    if (findRegion(initialState.eip) == nullptr) {
        return failure(initialState, cpu::StopReason::invalidState, 0U,
                       "Initial EIP is outside the registered executable regions");
    }

    std::uint64_t totalInstructions = 0U;
    auto state = initialState;
    while (true) {
        if (state.eip == exitAddress ||
            state.eip == kGuestApiThreadExitAddress) {
            cpu::ExecutionResult result{};
            result.state = state;
            result.reason = cpu::StopReason::completed;
            result.instructionsExecuted = totalInstructions;
            return result;
        }
        if (totalInstructions >= instructionLimit) {
            return failure(state, cpu::StopReason::instructionLimit,
                           totalInstructions, "Instruction budget exhausted");
        }

        const auto* region = findRegion(state.eip);
        if (region == nullptr) {
            return failure(state, cpu::StopReason::invalidBranch,
                           totalInstructions,
                           "Guest control flow left all registered executable regions");
        }

        auto result = cpu::run32FromMemory(
            memory, stack, region->base, region->size, state,
            instructionLimit - totalInstructions);
        totalInstructions += result.instructionsExecuted;
        result.instructionsExecuted = totalInstructions;
        state = result.state;

        if (state.eip == exitAddress &&
            (result.reason == cpu::StopReason::completed ||
             result.reason == cpu::StopReason::invalidBranch)) {
            result.reason = cpu::StopReason::completed;
            result.error.clear();
            return result;
        }

        if (result.reason == cpu::StopReason::externalCall) {
            // A CALL into another mapped executable image is guest code, not
            // an API thunk. Route it to that image first.
            if (findRegion(state.eip) != nullptr) {
                continue;
            }
            if (!dispatcher.hasHandler(state.eip)) {
                result.reason = cpu::StopReason::apiDispatchFailed;
                result.error =
                    "External CALL target is neither registered guest code nor an API thunk";
                return result;
            }
            const auto dispatched = dispatcher.dispatch(
                state.eip, state, memory, stack);
            if (!dispatched.success) {
                result.reason = cpu::StopReason::apiDispatchFailed;
                result.error = dispatched.error;
                return result;
            }
            if (state.eip == kGuestApiProcessExitAddress) {
                result.state = state;
                result.reason = cpu::StopReason::completed;
                result.instructionsExecuted = totalInstructions;
                result.error.clear();
                return result;
            }
            continue;
        }

        if (result.reason == cpu::StopReason::invalidBranch ||
            result.reason == cpu::StopReason::completed) {
            if (findRegion(state.eip) != nullptr) {
                continue;
            }
            result.reason = cpu::StopReason::invalidBranch;
            if (result.error.empty()) {
                result.error =
                    "Guest control flow left all registered executable regions";
            }
            return result;
        }

        return result;
    }
}

cpu::ExecutionResult run32WithApiDispatch(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    std::uint32_t codeBase,
    std::uint32_t codeSize,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit) {
    if (codeSize == 0U ||
        static_cast<std::uint64_t>(codeBase) + codeSize >
            std::numeric_limits<std::uint32_t>::max()) {
        cpu::ExecutionResult result{};
        result.state = initialState;
        result.reason = cpu::StopReason::invalidState;
        result.error = "Executable guest code range is invalid";
        return result;
    }
    const GuestCodeRegion32 region{codeBase, codeSize};
    const auto exitAddress =
        static_cast<std::uint32_t>(
            static_cast<std::uint64_t>(codeBase) + codeSize);
    return run32WithApiDispatch(
        memory, stack, std::span<const GuestCodeRegion32>(&region, 1U),
        initialState, dispatcher, exitAddress, instructionLimit);
}

} // namespace wincompat::runtime
