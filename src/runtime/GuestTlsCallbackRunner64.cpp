#include "wincompat/runtime/GuestTlsCallbackRunner64.hpp"

#include <limits>
#include <utility>

namespace wincompat::runtime {
namespace {

GuestTlsCallbackExecutionResult64 failure(
    std::string module, const char* message) {
    GuestTlsCallbackExecutionResult64 result{};
    result.failedModule = std::move(module);
    result.error = message;
    return result;
}

bool overlaps(std::uint64_t firstBase, std::uint64_t firstSize,
              std::uint64_t secondBase, std::uint64_t secondSize) {
    return firstBase < secondBase + secondSize &&
           secondBase < firstBase + firstSize;
}

} // namespace

GuestTlsCallbackExecutionResult64 executeGuestTlsCallbacks64(
    cpu::Memory64& memory, std::uint64_t tebBase,
    std::span<const GuestTlsCallback64> callbacks,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t stackBase, std::uint64_t stackSize,
    std::uint64_t exitAddress, std::uint64_t instructionLimit,
    std::uint32_t reason) {
    GuestTlsCallbackExecutionResult64 result{};
    if (callbacks.empty()) {
        result.success = true;
        return result;
    }

    std::uint64_t tlsVector = 0U;
    if (tebBase == 0U ||
        tebBase > std::numeric_limits<std::uint64_t>::max() - 0x60U ||
        !memory.read64(tebBase + 0x58U, tlsVector) || tlsVector == 0U ||
        !memory.canRead(tlsVector, sizeof(std::uint64_t)) ||
        stackBase == 0U || stackSize < 0x1000U ||
        stackSize > static_cast<std::uint64_t>(
            std::numeric_limits<std::size_t>::max()) ||
        stackBase > std::numeric_limits<std::uint64_t>::max() - stackSize ||
        (stackBase & 0xFULL) != 0U || (stackSize & 0xFULL) != 0U ||
        exitAddress == 0U ||
        exitAddress == std::numeric_limits<std::uint64_t>::max() ||
        instructionLimit == 0U) {
        return failure({}, "TLS callback stack, TEB, exit sentinel, or instruction budget is invalid");
    }

    const auto stackTop = stackBase + stackSize;
    const auto initialRsp = stackTop - 0x28U;
    if ((initialRsp & 0xFULL) != 8U ||
        overlaps(stackBase, stackSize, exitAddress, 1U)) {
        return failure({}, "TLS callback stack alignment or exit sentinel range is invalid");
    }

    for (const auto& region : codeRegions) {
        if (region.size == 0U ||
            region.size > std::numeric_limits<std::uint64_t>::max() - region.base ||
            overlaps(stackBase, stackSize, region.base, region.size) ||
            (exitAddress >= region.base &&
             exitAddress - region.base < region.size)) {
            return failure({}, "TLS callback code regions overlap the stack or exit sentinel");
        }
    }

    for (const auto& callback : callbacks) {
        if (callback.moduleName.empty() || callback.imageBase == 0U ||
            !memory.canRead(callback.imageBase, 1U) || callback.address == 0U ||
            !memory.canExecute(callback.address, 1U)) {
            return failure(callback.moduleName,
                           "TLS callback address or owning module is invalid");
        }
        bool inCodeRegion = false;
        for (const auto& region : codeRegions) {
            if (callback.address >= region.base &&
                callback.address - region.base < region.size) {
                inCodeRegion = true;
                break;
            }
        }
        if (!inCodeRegion) {
            return failure(callback.moduleName,
                           "TLS callback is outside the registered executable regions");
        }

        // The scheduler may pass its already-mapped worker stack here.
        // Borrow that mapping in this case: unmapping it would invalidate the
        // worker's live CPU context. Standalone callers still get an owned
        // temporary mapping that is released below.
        const bool ownsStackMapping = !memory.canWrite(
            stackBase, static_cast<std::size_t>(stackSize));
        if (ownsStackMapping &&
            !memory.map(stackBase, stackSize,
                        cpu::MemoryPermissions64{true, true, false})) {
            return failure(callback.moduleName,
                           "Could not reserve the temporary TLS callback stack");
        }

        const bool stackReady = memory.write64(initialRsp, exitAddress);
        if (!stackReady) {
            if (ownsStackMapping) {
                static_cast<void>(memory.unmap(stackBase, stackSize));
            }
            return failure(callback.moduleName,
                           "Could not initialize the TLS callback return sentinel");
        }

        cpu::CpuState64 initialState{};
        initialState.rip = callback.address;
        initialState.gsBase = tebBase;
        initialState.registers[cpu::registerIndex(cpu::Register64::rcx)] =
            callback.imageBase;
        initialState.registers[cpu::registerIndex(cpu::Register64::rdx)] = reason;
        initialState.registers[cpu::registerIndex(cpu::Register64::r8)] = 0U;
        initialState.registers[cpu::registerIndex(cpu::Register64::rsp)] =
            initialRsp;

        const auto execution = run64WithApiDispatch(
            memory, codeRegions, initialState, dispatcher, exitAddress,
            instructionLimit);
        if (ownsStackMapping &&
            !memory.unmap(stackBase, stackSize)) {
            return failure(callback.moduleName,
                           "Could not release the temporary TLS callback stack");
        }
        if (!execution.completed()) {
            GuestTlsCallbackExecutionResult64 failed{};
            failed.callbacksExecuted = result.callbacksExecuted;
            failed.failedModule = callback.moduleName;
            failed.error = execution.error.empty()
                ? "TLS callback execution did not complete"
                : execution.error;
            return failed;
        }
        ++result.callbacksExecuted;
    }

    result.success = true;
    return result;
}

} // namespace wincompat::runtime
