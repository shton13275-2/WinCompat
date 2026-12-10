#include "wincompat/runtime/GuestSeh.hpp"

#include "wincompat/runtime/GuestProcessEnvironment.hpp"

#include <array>
#include <cstdint>
#include <limits>

namespace wincompat::runtime {
namespace {

[[nodiscard]] GuestSehChainResult32 failure(
    GuestSehChainStatus32 status,
    std::uint32_t stackBase,
    std::uint32_t stackLimit,
    const char* message) {
    GuestSehChainResult32 result{};
    result.status = status;
    result.stackBase = stackBase;
    result.stackLimit = stackLimit;
    result.error = message;
    return result;
}

template <std::size_t Size>
void writeLittleEndian32(
    std::array<std::uint8_t, Size>& bytes,
    std::size_t offset,
    std::uint32_t value) noexcept {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xFFU);
    bytes[offset + 1U] =
        static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    bytes[offset + 2U] =
        static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    bytes[offset + 3U] =
        static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

[[nodiscard]] bool rangesOverlap(
    std::uint32_t leftAddress,
    std::size_t leftSize,
    std::uint32_t rightAddress,
    std::size_t rightSize) noexcept {
    const auto leftEnd =
        static_cast<std::uint64_t>(leftAddress) + leftSize;
    const auto rightEnd =
        static_cast<std::uint64_t>(rightAddress) + rightSize;
    return static_cast<std::uint64_t>(leftAddress) < rightEnd &&
        static_cast<std::uint64_t>(rightAddress) < leftEnd;
}

} // namespace


bool unwindGuestSehChainToStackPointer32(
    cpu::Memory32& memory,
    std::uint32_t tebAddress,
    std::uint32_t restoredStackPointer,
    std::size_t& removedFrames,
    std::string& error) {
    removedFrames = 0U;
    error.clear();

    std::uint32_t stackBase = 0U;
    std::uint32_t stackLimit = 0U;
    if (tebAddress == 0U ||
        !memory.read32(
            tebAddress + kGuestTeb32StackBaseOffset, stackBase) ||
        !memory.read32(
            tebAddress + kGuestTeb32StackLimitOffset, stackLimit) ||
        stackLimit >= stackBase ||
        restoredStackPointer < stackLimit ||
        restoredStackPointer > stackBase ||
        (restoredStackPointer & 3U) != 0U) {
        error = "The restored stack pointer is outside the active TEB stack bounds";
        return false;
    }

    const auto chain = inspectGuestSehChain32(memory, tebAddress);
    if (!chain.valid()) {
        error = "The active SEH chain is invalid: " + chain.error;
        return false;
    }

    // The newest registration is at the head and stack frames grow toward
    // lower addresses. A restored ESP above a record means that record's
    // storage has been abandoned and it must no longer be reachable.
    bool retainedFrameSeen = false;
    std::uint32_t newHead = kGuestSehNoExceptionList32;
    for (std::size_t index = 0U; index < chain.frameCount; ++index) {
        const auto& frame = chain.frames[index];
        const auto frameEnd =
            static_cast<std::uint64_t>(frame.frameAddress) +
            2U * sizeof(std::uint32_t);
        if (frame.frameAddress < restoredStackPointer) {
            if (frameEnd > restoredStackPointer) {
                error = "The restored stack pointer overlaps an SEH registration record";
                removedFrames = 0U;
                return false;
            }
            if (retainedFrameSeen) {
                error = "The SEH chain is not ordered by descending stack lifetime";
                removedFrames = 0U;
                return false;
            }
            ++removedFrames;
            continue;
        }
        if (!retainedFrameSeen) {
            newHead = frame.frameAddress;
            retainedFrameSeen = true;
        }
    }

    if (removedFrames == 0U) {
        return true;
    }
    if (!memory.write32(
            tebAddress + kGuestTeb32ExceptionListOffset, newHead)) {
        removedFrames = 0U;
        error = "Could not update the TEB exception-list head";
        return false;
    }
    return true;
}

GuestSehChainResult32 inspectGuestSehChain32(
    const cpu::Memory32& memory,
    std::uint32_t tebAddress,
    std::size_t maximumFrames) {
    if (tebAddress == 0U || maximumFrames == 0U ||
        maximumFrames > kGuestSehMaximumFrames32) {
        return failure(
            GuestSehChainStatus32::invalidLimit, 0U, 0U,
            "The TEB address or SEH frame limit is invalid");
    }

    constexpr auto kTebFieldsSize =
        kGuestTeb32StackLimitOffset + sizeof(std::uint32_t);
    if (!memory.canRead(tebAddress, kTebFieldsSize)) {
        return failure(
            GuestSehChainStatus32::invalidTeb, 0U, 0U,
            "The active thread TEB fields are not readable");
    }

    std::uint32_t frameAddress = 0U;
    std::uint32_t stackBase = 0U;
    std::uint32_t stackLimit = 0U;
    if (!memory.read32(
            tebAddress + kGuestTeb32ExceptionListOffset, frameAddress) ||
        !memory.read32(
            tebAddress + kGuestTeb32StackBaseOffset, stackBase) ||
        !memory.read32(
            tebAddress + kGuestTeb32StackLimitOffset, stackLimit)) {
        return failure(
            GuestSehChainStatus32::invalidTeb, 0U, 0U,
            "The active thread TEB fields could not be read");
    }
    if (stackLimit >= stackBase) {
        return failure(
            GuestSehChainStatus32::invalidStackBounds,
            stackBase, stackLimit,
            "The TEB stack bounds are invalid");
    }

    GuestSehChainResult32 result{};
    result.stackBase = stackBase;
    result.stackLimit = stackLimit;
    while (frameAddress != kGuestSehNoExceptionList32) {
        if (result.frameCount >= maximumFrames) {
            return failure(
                GuestSehChainStatus32::frameLimitExceeded,
                stackBase, stackLimit,
                "The SEH registration chain exceeds its frame limit");
        }

        const auto frameEnd =
            static_cast<std::uint64_t>(frameAddress) +
            2U * sizeof(std::uint32_t);
        if ((frameAddress & 3U) != 0U ||
            frameAddress < stackLimit ||
            frameEnd > stackBase ||
            frameEnd > std::numeric_limits<std::uint32_t>::max()) {
            return failure(
                GuestSehChainStatus32::invalidFrame,
                stackBase, stackLimit,
                "An SEH registration record is unaligned or outside the thread stack");
        }

        for (std::size_t index = 0U; index < result.frameCount; ++index) {
            if (result.frames[index].frameAddress == frameAddress) {
                return failure(
                    GuestSehChainStatus32::cycleDetected,
                    stackBase, stackLimit,
                    "The SEH registration chain contains a cycle");
            }
        }

        std::uint32_t next = 0U;
        std::uint32_t handler = 0U;
        if (!memory.read32(frameAddress, next) ||
            !memory.read32(
                frameAddress + sizeof(std::uint32_t), handler)) {
            return failure(
                GuestSehChainStatus32::unreadableFrame,
                stackBase, stackLimit,
                "An SEH registration record is not readable");
        }
        if (handler == 0U || !memory.canExecute(handler)) {
            return failure(
                GuestSehChainStatus32::invalidHandler,
                stackBase, stackLimit,
                "An SEH registration handler is not executable guest memory");
        }

        result.frames[result.frameCount++] =
            GuestSehRegistrationRecord32{frameAddress, next, handler};
        frameAddress = next;
    }

    result.status = GuestSehChainStatus32::success;
    return result;
}



bool buildGuestAccessViolationPacket32(
    const cpu::ExecutionResult& execution,
    cpu::Memory32& memory,
    std::uint32_t exceptionRecordAddress,
    std::uint32_t contextAddress,
    GuestExceptionPacket32& packet,
    std::string& error) {
    packet = {};
    error.clear();

    if (execution.reason != cpu::StopReason::memoryAccessViolation ||
        !execution.memoryFault.has_value()) {
        error = "Execution result does not contain a guest memory fault";
        return false;
    }

    const auto recordEnd =
        static_cast<std::uint64_t>(exceptionRecordAddress) +
        kGuestExceptionRecord32Size;
    const auto contextEnd =
        static_cast<std::uint64_t>(contextAddress) + kGuestContext32Size;
    if (exceptionRecordAddress == 0U || contextAddress == 0U ||
        (exceptionRecordAddress & 3U) != 0U ||
        (contextAddress & 3U) != 0U ||
        recordEnd > (static_cast<std::uint64_t>(
                         std::numeric_limits<std::uint32_t>::max()) + 1U) ||
        contextEnd > (static_cast<std::uint64_t>(
                          std::numeric_limits<std::uint32_t>::max()) + 1U) ||
        rangesOverlap(
            exceptionRecordAddress, kGuestExceptionRecord32Size,
            contextAddress, kGuestContext32Size)) {
        error = "The guest exception packet addresses are invalid or overlap";
        return false;
    }

    if (!memory.canWrite(exceptionRecordAddress, kGuestExceptionRecord32Size) ||
        !memory.canWrite(contextAddress, kGuestContext32Size)) {
        error = "The guest exception packet buffers must be writable";
        return false;
    }

    std::uint32_t accessType = 0U;
    switch (execution.memoryFault->access) {
    case cpu::MemoryAccessKind32::read:
        accessType = 0U;
        break;
    case cpu::MemoryAccessKind32::write:
        accessType = 1U;
        break;
    case cpu::MemoryAccessKind32::execute:
        accessType = 8U;
        break;
    }

    std::array<std::uint8_t, kGuestExceptionRecord32Size> record{};
    writeLittleEndian32(record, 0U, kGuestExceptionAccessViolation32);
    writeLittleEndian32(record, 4U, 0U);
    writeLittleEndian32(record, 8U, 0U);
    writeLittleEndian32(
        record, 12U, execution.memoryFault->instructionAddress);
    writeLittleEndian32(record, 16U, 2U);
    writeLittleEndian32(record, 20U, accessType);
    writeLittleEndian32(record, 24U, execution.memoryFault->faultAddress);

    // Win32 x86 CONTEXT layout. Only the integer register group is marked
    // valid; control selectors and floating-point/debug/extended state are
    // not modeled. EIP/EFLAGS/ESP/EBP are still copied for diagnostics.
    constexpr std::size_t kContextFlagsOffset = 0U;
    constexpr std::size_t kEdiOffset = 156U;
    constexpr std::size_t kEsiOffset = 160U;
    constexpr std::size_t kEbxOffset = 164U;
    constexpr std::size_t kEdxOffset = 168U;
    constexpr std::size_t kEcxOffset = 172U;
    constexpr std::size_t kEaxOffset = 176U;
    constexpr std::size_t kEbpOffset = 180U;
    constexpr std::size_t kEipOffset = 184U;
    constexpr std::size_t kEFlagsOffset = 192U;
    constexpr std::size_t kEspOffset = 196U;

    std::array<std::uint8_t, kGuestContext32Size> context{};
    writeLittleEndian32(
        context, kContextFlagsOffset, kGuestContextI386Integer32);
    writeLittleEndian32(
        context, kEdiOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::edi)]);
    writeLittleEndian32(
        context, kEsiOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::esi)]);
    writeLittleEndian32(
        context, kEbxOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::ebx)]);
    writeLittleEndian32(
        context, kEdxOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::edx)]);
    writeLittleEndian32(
        context, kEcxOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::ecx)]);
    writeLittleEndian32(
        context, kEaxOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::eax)]);
    writeLittleEndian32(
        context, kEbpOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::ebp)]);
    writeLittleEndian32(
        context, kEipOffset,
        execution.memoryFault->instructionAddress);
    writeLittleEndian32(context, kEFlagsOffset, execution.state.eflags);
    writeLittleEndian32(
        context, kEspOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::esp)]);

    // Preflight checks ensure both writes target complete writable regions.
    // Write the context first so the record is not published before its
    // referenced context has been populated.
    if (!memory.writeBytes(contextAddress, context) ||
        !memory.writeBytes(exceptionRecordAddress, record)) {
        error = "Could not write the guest exception packet";
        return false;
    }

    packet.exceptionRecordAddress = exceptionRecordAddress;
    packet.contextAddress = contextAddress;
    packet.exceptionCode = kGuestExceptionAccessViolation32;
    packet.exceptionAddress = execution.memoryFault->instructionAddress;
    packet.accessType = accessType;
    packet.faultAddress = execution.memoryFault->faultAddress;
    return true;
}



GuestSehHandlerInvokeResult32 invokeGuestSehHandler32(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    std::uint32_t tebAddress,
    const GuestSehRegistrationRecord32& frame,
    const GuestExceptionPacket32& packet,
    std::span<const GuestCodeRegion32> codeRegions,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit) {
    GuestSehHandlerInvokeResult32 invocation{};
    invocation.state = initialState;

    const auto fail = [&invocation](
        GuestSehHandlerInvokeStatus32 status,
        const char* message) {
        invocation.status = status;
        invocation.error = message;
        return invocation;
    };

    if (tebAddress == 0U || frame.frameAddress == 0U ||
        frame.handler == 0U || !stack.valid() ||
        !stack.usesMemory(memory) || codeRegions.empty() ||
        codeRegions.size() > 4096U || instructionLimit == 0U ||
        instructionLimit > kGuestSehHandlerMaximumInstructionLimit32) {
        return fail(
            GuestSehHandlerInvokeStatus32::invalidInput,
            "The TEB, registration frame, stack, code regions, or instruction limit is invalid");
    }

    const auto chain = inspectGuestSehChain32(memory, tebAddress);
    if (!chain.valid()) {
        return fail(
            GuestSehHandlerInvokeStatus32::invalidFrame,
            "The active TEB SEH chain could not be validated");
    }

    bool activeFrameFound = false;
    for (std::size_t index = 0U; index < chain.frameCount; ++index) {
        const auto& candidate = chain.frames[index];
        if (candidate.frameAddress == frame.frameAddress &&
            candidate.next == frame.next &&
            candidate.handler == frame.handler) {
            activeFrameFound = true;
            break;
        }
    }
    const auto registrationEnd =
        static_cast<std::uint64_t>(frame.frameAddress) +
        2U * sizeof(std::uint32_t);
    if (!activeFrameFound ||
        !memory.canExecute(frame.handler, 1U) ||
        stack.base() < chain.stackLimit ||
        stack.top() > chain.stackBase ||
        stack.stackPointer() < chain.stackLimit ||
        stack.stackPointer() > chain.stackBase ||
        frame.frameAddress < stack.base() ||
        registrationEnd > stack.top()) {
        return fail(
            GuestSehHandlerInvokeStatus32::invalidFrame,
            "The requested handler is not the matching active TEB registration frame");
    }

    std::uint32_t exceptionCode = 0U;
    std::uint32_t contextFlags = 0U;
    if (packet.exceptionRecordAddress == 0U ||
        packet.contextAddress == 0U ||
        !memory.canRead(
            packet.exceptionRecordAddress, kGuestExceptionRecord32Size) ||
        !memory.canRead(packet.contextAddress, kGuestContext32Size) ||
        !memory.canWrite(packet.contextAddress, kGuestContext32Size) ||
        !memory.read32(packet.exceptionRecordAddress, exceptionCode) ||
        !memory.read32(packet.contextAddress, contextFlags) ||
        exceptionCode != packet.exceptionCode ||
        exceptionCode != kGuestExceptionAccessViolation32 ||
        contextFlags != kGuestContextI386Integer32) {
        return fail(
            GuestSehHandlerInvokeStatus32::invalidExceptionPacket,
            "The exception record or writable x86 CONTEXT packet is invalid");
    }

    bool handlerCovered = false;
    for (const auto& region : codeRegions) {
        const auto regionEnd =
            static_cast<std::uint64_t>(region.base) + region.size;
        if (region.size != 0U && frame.handler >= region.base &&
            static_cast<std::uint64_t>(frame.handler) < regionEnd) {
            handlerCovered = true;
        }
        if (region.size != 0U &&
            kGuestSehHandlerReturnAddress32 >= region.base &&
            static_cast<std::uint64_t>(kGuestSehHandlerReturnAddress32) <
                regionEnd) {
            return fail(
                GuestSehHandlerInvokeStatus32::invalidCodeRegions,
                "The synthetic handler return address overlaps guest code");
        }
    }
    cpu::MemoryPermissions returnPermissions{};
    if (!handlerCovered ||
        memory.permissionsAt(kGuestSehHandlerReturnAddress32,
                              returnPermissions)) {
        return fail(
            GuestSehHandlerInvokeStatus32::invalidCodeRegions,
            "The handler is outside the supplied code regions or the return sentinel is mapped");
    }

    const auto originalStackPointer = stack.stackPointer();
    const auto restoreStack = [&stack, originalStackPointer, &invocation]() {
        if (!stack.setStackPointer(originalStackPointer)) {
            invocation.status = GuestSehHandlerInvokeStatus32::stackFault;
            invocation.error = "Could not restore the guest stack after SEH handler invocation";
            return false;
        }
        invocation.state.registers[
            static_cast<std::size_t>(cpu::Register32::esp)] =
            originalStackPointer;
        return true;
    };

    // Reserve an x86 EXCEPTION_REGISTRATION_RECORD* dispatcher slot first.
    if (!stack.push32(kGuestSehNoExceptionList32)) {
        return fail(
            GuestSehHandlerInvokeStatus32::stackFault,
            "The guest stack cannot reserve the dispatcher slot");
    }
    invocation.dispatcherStateAddress = stack.stackPointer();

    // x86 stack at handler entry: return address, then arguments 1..4.
    if (!stack.push32(invocation.dispatcherStateAddress) ||
        !stack.push32(packet.contextAddress) ||
        !stack.push32(frame.frameAddress) ||
        !stack.push32(packet.exceptionRecordAddress) ||
        !stack.push32(kGuestSehHandlerReturnAddress32)) {
        static_cast<void>(restoreStack());
        return fail(
            GuestSehHandlerInvokeStatus32::stackFault,
            "The guest stack cannot hold the SEH handler call frame");
    }

    const auto callStackPointer = stack.stackPointer();
    const auto callFrameSize =
        static_cast<std::size_t>(originalStackPointer - callStackPointer);
    if (rangesOverlap(
            callStackPointer, callFrameSize,
            frame.frameAddress, 2U * sizeof(std::uint32_t)) ||
        rangesOverlap(
            callStackPointer, callFrameSize,
            packet.exceptionRecordAddress, kGuestExceptionRecord32Size) ||
        rangesOverlap(
            callStackPointer, callFrameSize,
            packet.contextAddress, kGuestContext32Size)) {
        static_cast<void>(restoreStack());
        return fail(
            GuestSehHandlerInvokeStatus32::invalidInput,
            "The SEH call frame overlaps its registration or exception packet");
    }

    initialState.eip = frame.handler;
    initialState.fsBase = tebAddress;
    initialState.registers[
        static_cast<std::size_t>(cpu::Register32::esp)] = callStackPointer;

    const auto execution = run32WithApiDispatch(
        memory, stack, codeRegions, initialState, dispatcher,
        kGuestSehHandlerReturnAddress32, instructionLimit);
    invocation.state = execution.state;
    invocation.instructionsExecuted = execution.instructionsExecuted;

    if (execution.reason != cpu::StopReason::completed ||
        execution.state.eip != kGuestSehHandlerReturnAddress32) {
        const auto status =
            execution.reason == cpu::StopReason::instructionLimit
                ? GuestSehHandlerInvokeStatus32::instructionLimit
                : GuestSehHandlerInvokeStatus32::executionFailed;
        const auto message = execution.error.empty()
            ? "The guest SEH handler did not return normally"
            : execution.error;
        static_cast<void>(restoreStack());
        invocation.status = status;
        invocation.error = message;
        return invocation;
    }

    // Native x86 handlers may use either caller or callee argument cleanup.
    const auto cdeclStackPointer =
        static_cast<std::uint64_t>(originalStackPointer) - 20U;
    const auto stdcallStackPointer =
        static_cast<std::uint64_t>(originalStackPointer) - 4U;
    const auto finalStackPointer = stack.stackPointer();
    if (finalStackPointer != cdeclStackPointer &&
        finalStackPointer != stdcallStackPointer) {
        static_cast<void>(restoreStack());
        return fail(
            GuestSehHandlerInvokeStatus32::stackFault,
            "The SEH handler returned with an unexpected guest stack pointer");
    }

    if (!memory.read32(
            invocation.dispatcherStateAddress,
            invocation.dispatcherValue)) {
        static_cast<void>(restoreStack());
        return fail(
            GuestSehHandlerInvokeStatus32::stackFault,
            "The x86 dispatcher state slot could not be read");
    }

    if (!restoreStack()) {
        return invocation;
    }

    invocation.rawDisposition = execution.state.registers[
        static_cast<std::size_t>(cpu::Register32::eax)];
    switch (invocation.rawDisposition) {
    case static_cast<std::uint32_t>(
        GuestSehHandlerDisposition32::continueExecution):
        invocation.disposition =
            GuestSehHandlerDisposition32::continueExecution;
        break;
    case static_cast<std::uint32_t>(
        GuestSehHandlerDisposition32::continueSearch):
        invocation.disposition =
            GuestSehHandlerDisposition32::continueSearch;
        break;
    case static_cast<std::uint32_t>(
        GuestSehHandlerDisposition32::nestedException):
        invocation.disposition =
            GuestSehHandlerDisposition32::nestedException;
        break;
    case static_cast<std::uint32_t>(
        GuestSehHandlerDisposition32::collidedUnwind):
        invocation.disposition =
            GuestSehHandlerDisposition32::collidedUnwind;
        break;
    default:
        return fail(
            GuestSehHandlerInvokeStatus32::invalidDisposition,
            "The x86 SEH handler returned an invalid EXCEPTION_DISPOSITION");
    }

    invocation.status = GuestSehHandlerInvokeStatus32::success;
    invocation.error.clear();
    return invocation;
}

} // namespace wincompat::runtime
