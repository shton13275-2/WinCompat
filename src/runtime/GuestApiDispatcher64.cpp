#include "wincompat/runtime/GuestApiDispatcher64.hpp"

#include <limits>
#include <utility>

namespace wincompat::runtime {
namespace {

cpu::ExecutionResult64 failure(cpu::CpuState64 state,
                               cpu::StopReason64 reason,
                               std::uint64_t executed,
                               std::string message) {
    cpu::ExecutionResult64 result{};
    result.state = state;
    result.reason = reason;
    result.instructionsExecuted = executed;
    result.error = std::move(message);
    return result;
}

} // namespace

bool GuestApiDispatcher64::registerHandler(
    std::uint64_t guestAddress, GuestApiHandler64 handler) {
    if (guestAddress == 0U || !handler ||
        yieldHandlers_.contains(guestAddress) ||
        retryHandlers_.contains(guestAddress)) {
        return false;
    }
    return handlers_.emplace(guestAddress, std::move(handler)).second;
}

bool GuestApiDispatcher64::registerYieldHandler(
    std::uint64_t guestAddress, GuestApiYieldHandler64 handler) {
    if (guestAddress == 0U || !handler || handlers_.contains(guestAddress) ||
        threadExitHandlers_.contains(guestAddress) ||
        yieldHandlers_.contains(guestAddress) ||
        retryHandlers_.contains(guestAddress)) {
        return false;
    }
    try {
        return yieldHandlers_.emplace(guestAddress, std::move(handler)).second;
    } catch (...) {
        return false;
    }
}

bool GuestApiDispatcher64::registerRetryHandler(
    std::uint64_t guestAddress, GuestApiRetryHandler64 handler) {
    if (guestAddress == 0U || !handler || handlers_.contains(guestAddress) ||
        yieldHandlers_.contains(guestAddress) ||
        retryHandlers_.contains(guestAddress)) {
        return false;
    }
    try {
        return retryHandlers_.emplace(guestAddress, std::move(handler)).second;
    } catch (...) {
        return false;
    }
}

bool GuestApiDispatcher64::registerThreadExitHandler(
    std::uint64_t guestAddress, GuestApiHandler64 handler) {
    if (!registerHandler(guestAddress, std::move(handler))) return false;
    try {
        threadExitHandlers_.insert(guestAddress);
    } catch (...) {
        handlers_.erase(guestAddress);
        return false;
    }
    return true;
}

bool GuestApiDispatcher64::unregisterHandler(
    std::uint64_t guestAddress) noexcept {
    const auto handlerRemoved = handlers_.erase(guestAddress) != 0U;
    const auto yieldRemoved = yieldHandlers_.erase(guestAddress) != 0U;
    const auto retryRemoved = retryHandlers_.erase(guestAddress) != 0U;
    const auto exitRemoved = threadExitHandlers_.erase(guestAddress) != 0U;
    return handlerRemoved || yieldRemoved || retryRemoved || exitRemoved;
}

bool GuestApiDispatcher64::hasHandler(
    std::uint64_t guestAddress) const noexcept {
    return handlers_.find(guestAddress) != handlers_.end() ||
           yieldHandlers_.find(guestAddress) != yieldHandlers_.end() ||
           retryHandlers_.find(guestAddress) != retryHandlers_.end();
}

bool GuestApiDispatcher64::hasRetryHandler(
    std::uint64_t guestAddress) const noexcept {
    return retryHandlers_.find(guestAddress) != retryHandlers_.end();
}

ApiDispatchResult64 GuestApiDispatcher64::dispatch(
    std::uint64_t guestAddress,
    cpu::CpuState64& state,
    cpu::Memory64& memory,
    std::uint64_t exitAddress) const {
    const auto found = handlers_.find(guestAddress);
    const auto yieldFound = yieldHandlers_.find(guestAddress);
    const auto retryFound = retryHandlers_.find(guestAddress);
    if (found == handlers_.end() && yieldFound == yieldHandlers_.end() &&
        retryFound == retryHandlers_.end()) {
        return {false, "No x64 guest API handler is registered"};
    }
    if (!memory.canExecute(guestAddress, 1U)) {
        return {false, "x64 guest API thunk is not executable"};
    }

    const auto stackPointer = state.registers[
        cpu::registerIndex(cpu::Register64::rsp)];
    const bool exitsThread = threadExitHandlers_.contains(guestAddress);
    std::uint64_t returnAddress = 0U;
    if (!exitsThread &&
        (!memory.read64(stackPointer, returnAddress) ||
         (returnAddress != exitAddress &&
          !memory.canExecute(returnAddress, 1U)))) {
        return {false, "x64 API call has no valid executable return address"};
    }

    const auto originalRip = state.rip;
    bool succeeded = false;
    bool shouldYield = false;
    try {
        if (retryFound != retryHandlers_.end()) {
            succeeded = retryFound->second(state, memory, shouldYield);
        } else if (yieldFound != yieldHandlers_.end()) {
            succeeded = yieldFound->second(state, memory, shouldYield);
        } else {
            succeeded = found->second(state, memory);
        }
    } catch (...) {
        return {false, "x64 guest API handler raised an exception"};
    }
    if (!succeeded) {
        return {false, "x64 guest API handler reported failure"};
    }
    if (state.rip != originalRip ||
        state.registers[cpu::registerIndex(cpu::Register64::rsp)] !=
            stackPointer) {
        return {false, "x64 API handler changed RIP or RSP unexpectedly"};
    }
    if (retryFound != retryHandlers_.end() && shouldYield) {
        return {true, {}, true};
    }
    if (yieldFound != yieldHandlers_.end() && shouldYield) {
        if (stackPointer > std::numeric_limits<std::uint64_t>::max() - 8U) {
            return {false, "x64 API yield stack pointer overflows"};
        }
        state.registers[cpu::registerIndex(cpu::Register64::rsp)] =
            stackPointer + 8U;
        state.rip = returnAddress;
        return {true, {}, true};
    }
    if (exitsThread) {
        if (exitAddress == 0U) {
            return {false, "Thread-exit API requires a scheduler exit address"};
        }
        state.rip = exitAddress;
        return {true, {}};
    }
    if (stackPointer > std::numeric_limits<std::uint64_t>::max() - 8U) {
        return {false, "x64 API return stack pointer overflows"};
    }

    state.registers[cpu::registerIndex(cpu::Register64::rsp)] =
        stackPointer + 8U;
    state.rip = returnAddress;
    return {true, {}};
}

cpu::ExecutionResult64 run64WithApiDispatch(
    cpu::Memory64& memory,
    std::span<const GuestCodeRegion64> codeRegions,
    cpu::CpuState64 initialState,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t exitAddress,
    std::uint64_t instructionLimit) {
    if (codeRegions.empty() || codeRegions.size() > 4096U ||
        exitAddress == 0U) {
        return failure(initialState, cpu::StopReason64::invalidState, 0U,
                       "x64 executable region list or exit address is invalid");
    }

    for (std::size_t index = 0U; index < codeRegions.size(); ++index) {
        const auto& region = codeRegions[index];
        if (region.size == 0U ||
            region.size > static_cast<std::uint64_t>(
                std::numeric_limits<std::size_t>::max()) ||
            region.size > std::numeric_limits<std::uint64_t>::max() -
                region.base ||
            !memory.canExecute(region.base,
                               static_cast<std::size_t>(region.size))) {
            return failure(initialState, cpu::StopReason64::memoryFault, 0U,
                           "An x64 code region is not mapped executable memory");
        }

        const auto end = region.base + region.size;
        for (std::size_t other = 0U; other < index; ++other) {
            const auto& previous = codeRegions[other];
            const auto previousEnd = previous.base + previous.size;
            if (region.base < previousEnd && previous.base < end) {
                return failure(initialState, cpu::StopReason64::invalidState,
                               0U, "x64 executable regions overlap");
            }
        }
    }

    const auto findRegion = [codeRegions](std::uint64_t address)
        -> const GuestCodeRegion64* {
        for (const auto& region : codeRegions) {
            if (address >= region.base &&
                address - region.base < region.size) {
                return &region;
            }
        }
        return nullptr;
    };

    if (initialState.rip == 0U) {
        initialState.rip = codeRegions.front().base;
    }
    if (initialState.rip != exitAddress &&
        findRegion(initialState.rip) == nullptr &&
        !dispatcher.hasRetryHandler(initialState.rip)) {
        return failure(initialState, cpu::StopReason64::invalidState, 0U,
                       "Initial RIP is outside registered x64 code regions");
    }

    std::uint64_t totalInstructions = 0U;
    auto state = initialState;
    while (true) {
        if (state.rip == exitAddress) {
            cpu::ExecutionResult64 result{};
            result.state = state;
            result.reason = cpu::StopReason64::completed;
            result.instructionsExecuted = totalInstructions;
            return result;
        }
        if (dispatcher.hasRetryHandler(state.rip)) {
            const auto dispatched = dispatcher.dispatch(
                state.rip, state, memory, exitAddress);
            if (!dispatched.success) {
                return failure(state, cpu::StopReason64::apiDispatchFailed,
                               totalInstructions, dispatched.error);
            }
            if (dispatched.yielded) {
                cpu::ExecutionResult64 yielded{};
                yielded.state = state;
                yielded.reason = cpu::StopReason64::apiYielded;
                yielded.instructionsExecuted = totalInstructions;
                return yielded;
            }
            continue;
        }
        if (totalInstructions >= instructionLimit) {
            return failure(state, cpu::StopReason64::instructionLimit,
                           totalInstructions, "x64 instruction budget exhausted");
        }

        const auto* region = findRegion(state.rip);
        if (region == nullptr) {
            return failure(state, cpu::StopReason64::invalidBranchTarget,
                           totalInstructions,
                           "x64 control flow left all registered code regions");
        }

        auto result = cpu::run64FromMemory(
            memory, region->base, region->size, state,
            instructionLimit - totalInstructions);
        totalInstructions += result.instructionsExecuted;
        state = result.state;

        if (state.rip == exitAddress &&
            (result.reason == cpu::StopReason64::completed ||
             result.reason == cpu::StopReason64::externalBranch ||
             result.reason == cpu::StopReason64::externalReturn)) {
            result.reason = cpu::StopReason64::completed;
            result.instructionsExecuted = totalInstructions;
            result.error.clear();
            return result;
        }

        if (result.reason == cpu::StopReason64::externalCall) {
            if (findRegion(state.rip) != nullptr) {
                continue;
            }
            if (!dispatcher.hasHandler(state.rip)) {
                return failure(state, cpu::StopReason64::invalidBranchTarget,
                               totalInstructions,
                               "External x64 CALL target is neither guest code nor a registered API thunk");
            }
            const auto dispatched = dispatcher.dispatch(
                state.rip, state, memory, exitAddress);
            if (!dispatched.success) {
                return failure(state, cpu::StopReason64::apiDispatchFailed,
                               totalInstructions, dispatched.error);
            }
            if (dispatched.yielded) {
                cpu::ExecutionResult64 yielded{};
                yielded.state = state;
                yielded.reason = cpu::StopReason64::apiYielded;
                yielded.instructionsExecuted = totalInstructions;
                return yielded;
            }
            continue;
        }

        if (result.reason == cpu::StopReason64::externalBranch &&
            (dispatcher.hasHandler(state.rip) ||
             dispatcher.hasRetryHandler(state.rip))) {
            // A tail call can JMP directly to an imported API thunk. The
            // caller's return address is already on the guest stack, so the
            // normal dispatcher path can execute the thunk and return to it.
            const auto dispatched = dispatcher.dispatch(
                state.rip, state, memory, exitAddress);
            if (!dispatched.success) {
                return failure(state, cpu::StopReason64::apiDispatchFailed,
                               totalInstructions, dispatched.error);
            }
            if (dispatched.yielded) {
                cpu::ExecutionResult64 yielded{};
                yielded.state = state;
                yielded.reason = cpu::StopReason64::apiYielded;
                yielded.instructionsExecuted = totalInstructions;
                return yielded;
            }
            continue;
        }

        if (result.reason == cpu::StopReason64::externalBranch ||
            result.reason == cpu::StopReason64::externalReturn ||
            result.reason == cpu::StopReason64::completed) {
            if (findRegion(state.rip) != nullptr) {
                continue;
            }
            return failure(state, cpu::StopReason64::invalidBranchTarget,
                           totalInstructions,
                           "x64 control-flow target is outside registered code regions");
        }

        result.instructionsExecuted = totalInstructions;
        return result;
    }
}

} // namespace wincompat::runtime
