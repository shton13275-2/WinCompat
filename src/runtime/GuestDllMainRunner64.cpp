#include "wincompat/runtime/GuestDllMainRunner64.hpp"

#include <limits>

namespace wincompat::runtime {
namespace {

GuestDllMainExecutionResult64 fail(
    const GuestLoadedModuleInfo64& module, const char* message) {
    GuestDllMainExecutionResult64 result{};
    result.failedModule = module.baseName;
    result.error = message;
    return result;
}

} // namespace

GuestDllMainExecutionResult64 executeGuestDllMain64(
    cpu::Memory64& memory, std::uint64_t tebBase,
    const GuestLoadedModuleInfo64& module,
    std::span<const GuestCodeRegion64> codeRegions,
    const GuestApiDispatcher64& dispatcher,
    std::uint64_t stackBase, std::uint64_t stackSize,
    std::uint64_t exitAddress, std::uint64_t instructionLimit,
    std::uint32_t reason, std::uint64_t reserved) {
    GuestDllMainExecutionResult64 result{};
    if (module.entryPoint == 0U) {
        result.success = true;
        return result;
    }
    if (module.baseName.empty() || module.imageBase == 0U ||
        module.imageSize == 0U ||
        module.imageSize > std::numeric_limits<std::uint64_t>::max() - module.imageBase ||
        module.entryPoint < module.imageBase ||
        module.entryPoint - module.imageBase >= module.imageSize ||
        !memory.canRead(module.imageBase, 1U) ||
        !memory.canExecute(module.entryPoint, 1U) ||
        tebBase == 0U || !memory.canRead(tebBase, 0x60U) ||
        stackBase == 0U || stackSize < 0x1000U ||
        (stackBase & 0xFULL) != 0U || (stackSize & 0xFULL) != 0U ||
        stackSize > static_cast<std::uint64_t>(
            std::numeric_limits<std::size_t>::max()) ||
        stackBase > std::numeric_limits<std::uint64_t>::max() - stackSize ||
        exitAddress == 0U || instructionLimit == 0U) {
        return fail(module, "DllMain image, entry point, TEB, stack, or execution budget is invalid");
    }

    bool inCodeRegion = false;
    for (const auto& region : codeRegions) {
        if (region.size == 0U ||
            region.size > std::numeric_limits<std::uint64_t>::max() - region.base) {
            return fail(module, "DllMain executable region metadata is invalid");
        }
        if (module.entryPoint >= region.base &&
            module.entryPoint - region.base < region.size) {
            inCodeRegion = true;
        }
    }
    if (!inCodeRegion) {
        return fail(module, "DllMain entry point is outside registered executable regions");
    }

    const auto stackTop = stackBase + stackSize;
    const auto initialRsp = stackTop - 0x28U;
    if ((initialRsp & 0xFULL) != 8U ||
        (exitAddress >= stackBase && exitAddress < stackTop)) {
        return fail(module, "DllMain stack alignment or return sentinel range is invalid");
    }
    // Scheduler lifecycle hooks can supply an already-mapped worker stack.
    // Borrow it without unmapping the scheduler's backing region afterward.
    const bool ownsStackMapping = !memory.canWrite(
        stackBase, static_cast<std::size_t>(stackSize));
    if (ownsStackMapping &&
        !memory.map(stackBase, stackSize,
                    cpu::MemoryPermissions64{true, true, false})) {
        return fail(module, "Could not reserve the temporary DllMain stack");
    }
    if (!memory.write64(initialRsp, exitAddress)) {
        if (ownsStackMapping) {
            static_cast<void>(memory.unmap(stackBase, stackSize));
        }
        return fail(module, "Could not initialize the DllMain return sentinel");
    }

    cpu::CpuState64 initialState{};
    initialState.rip = module.entryPoint;
    initialState.gsBase = tebBase;
    initialState.registers[cpu::registerIndex(cpu::Register64::rcx)] =
        module.imageBase;
    initialState.registers[cpu::registerIndex(cpu::Register64::rdx)] = reason;
    initialState.registers[cpu::registerIndex(cpu::Register64::r8)] = reserved;
    initialState.registers[cpu::registerIndex(cpu::Register64::rsp)] =
        initialRsp;

    const auto execution = run64WithApiDispatch(
        memory, codeRegions, initialState, dispatcher, exitAddress,
        instructionLimit);
    if (ownsStackMapping && !memory.unmap(stackBase, stackSize)) {
        return fail(module, "Could not release the temporary DllMain stack");
    }
    if (!execution.completed()) {
        GuestDllMainExecutionResult64 failed{};
        failed.failedModule = module.baseName;
        failed.error = execution.error.empty()
            ? "DllMain execution did not complete" : execution.error;
        return failed;
    }
    if (reason == 1U && execution.state.registers[
            cpu::registerIndex(cpu::Register64::rax)] == 0U) {
        return fail(module, "DllMain returned FALSE for DLL_PROCESS_ATTACH");
    }

    result.success = true;
    result.invoked = true;
    return result;
}

} // namespace wincompat::runtime
