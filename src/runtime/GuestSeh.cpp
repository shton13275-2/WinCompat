#include "wincompat/runtime/GuestSeh.hpp"

#include <algorithm>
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


GuestSehUnwindPlan32 prepareGuestSehUnwind32(
    const cpu::Memory32& memory,
    std::uint32_t tebAddress,
    std::uint32_t targetFrame,
    std::size_t maximumFrames) {
    GuestSehUnwindPlan32 plan{};
    plan.tebAddress = tebAddress;
    plan.targetFrame = targetFrame;

    const auto chain = inspectGuestSehChain32(
        memory, tebAddress, maximumFrames);
    if (!chain.valid()) {
        plan.status = GuestSehUnwindPlanStatus32::invalidChain;
        plan.error = chain.error;
        return plan;
    }

    plan.chainFrameCount = chain.frameCount;
    plan.chainFrames = chain.frames;
    plan.originalHead = chain.frameCount == 0U
        ? kGuestSehNoExceptionList32
        : chain.frames[0U].frameAddress;

    if (targetFrame == kGuestSehNoExceptionList32) {
        plan.removedFrameCount = chain.frameCount;
    } else {
        std::size_t targetIndex = chain.frameCount;
        for (std::size_t index = 0U; index < chain.frameCount; ++index) {
            if (chain.frames[index].frameAddress == targetFrame) {
                targetIndex = index;
                break;
            }
        }
        if (targetIndex == chain.frameCount) {
            plan.status = GuestSehUnwindPlanStatus32::targetNotFound;
            plan.error = "The target frame is not present in the active SEH chain";
            return plan;
        }
        plan.removedFrameCount = targetIndex;
    }

    plan.status = GuestSehUnwindPlanStatus32::success;
    plan.error.clear();
    return plan;
}

bool applyGuestSehUnwind32(
    cpu::Memory32& memory,
    const GuestSehUnwindPlan32& plan,
    std::string& error) {
    error.clear();
    if (!plan.valid() || plan.tebAddress == 0U ||
        plan.chainFrameCount > kGuestSehMaximumFrames32 ||
        plan.removedFrameCount > plan.chainFrameCount) {
        error = "The SEH unwind plan is invalid";
        return false;
    }

    const auto current = inspectGuestSehChain32(
        memory, plan.tebAddress, kGuestSehMaximumFrames32);
    if (!current.valid() ||
        current.frameCount != plan.chainFrameCount) {
        error = "The active SEH chain changed after the unwind plan was prepared";
        return false;
    }

    const auto currentHead = current.frameCount == 0U
        ? kGuestSehNoExceptionList32
        : current.frames[0U].frameAddress;
    if (currentHead != plan.originalHead) {
        error = "The active SEH chain head no longer matches the unwind plan";
        return false;
    }
    for (std::size_t index = 0U; index < current.frameCount; ++index) {
        const auto& actual = current.frames[index];
        const auto& expected = plan.chainFrames[index];
        if (actual.frameAddress != expected.frameAddress ||
            actual.next != expected.next ||
            actual.handler != expected.handler) {
            error = "An SEH registration record changed after planning";
            return false;
        }
    }

    if (plan.targetFrame == kGuestSehNoExceptionList32) {
        if (plan.removedFrameCount != current.frameCount) {
            error = "The full-chain unwind plan has an inconsistent boundary";
            return false;
        }
    } else if (plan.removedFrameCount >= current.frameCount ||
               current.frames[plan.removedFrameCount].frameAddress !=
                   plan.targetFrame) {
        error = "The unwind target no longer matches the planned chain boundary";
        return false;
    }

    const auto exceptionListAddress =
        static_cast<std::uint64_t>(plan.tebAddress) +
        kGuestTeb32ExceptionListOffset;
    if (exceptionListAddress >
            std::numeric_limits<std::uint32_t>::max() ||
        !memory.canWrite(
            static_cast<std::uint32_t>(exceptionListAddress),
            sizeof(std::uint32_t)) ||
        !memory.write32(
            static_cast<std::uint32_t>(exceptionListAddress),
            plan.targetFrame)) {
        error = "Could not update TEB.ExceptionList for the SEH unwind";
        return false;
    }
    return true;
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


GuestExceptionRecordChainResult32 inspectGuestExceptionRecordChain32(
    const cpu::Memory32& memory,
    std::uint32_t exceptionRecordAddress,
    std::size_t maximumRecords) {
    GuestExceptionRecordChainResult32 result{};
    const auto fail = [&result](
        GuestExceptionRecordChainStatus32 status,
        const char* message) {
        result.status = status;
        result.error = message;
        return result;
    };

    if (exceptionRecordAddress == 0U || maximumRecords == 0U ||
        maximumRecords > kGuestExceptionMaximumNestedRecords32) {
        return fail(
            GuestExceptionRecordChainStatus32::invalidInput,
            "The exception-record address or chain limit is invalid");
    }

    auto current = exceptionRecordAddress;
    while (current != 0U) {
        if (result.recordCount >= maximumRecords) {
            return fail(
                GuestExceptionRecordChainStatus32::recordLimitExceeded,
                "The nested exception-record chain exceeds its record limit");
        }
        const auto recordEnd =
            static_cast<std::uint64_t>(current) +
            kGuestExceptionRecord32Size;
        if ((current & 3U) != 0U ||
            recordEnd >
                static_cast<std::uint64_t>(
                    std::numeric_limits<std::uint32_t>::max()) + 1U) {
            return fail(
                GuestExceptionRecordChainStatus32::invalidRecordAddress,
                "An exception record is unaligned or wraps the x86 address space");
        }
        for (std::size_t index = 0U; index < result.recordCount; ++index) {
            const auto previous = result.addresses[index];
            if (previous == current) {
                return fail(
                    GuestExceptionRecordChainStatus32::cycleDetected,
                    "The nested exception-record chain contains a cycle");
            }
            if (rangesOverlap(
                    current, kGuestExceptionRecord32Size,
                    previous, kGuestExceptionRecord32Size)) {
                return fail(
                    GuestExceptionRecordChainStatus32::invalidRecordAddress,
                    "Exception records in the nested chain overlap");
            }
        }
        if (!memory.canRead(current, kGuestExceptionRecord32Size)) {
            return fail(
                GuestExceptionRecordChainStatus32::unreadableRecord,
                "An exception record in the nested chain is not fully readable");
        }

        result.addresses[result.recordCount] = current;
        ++result.recordCount;
        std::uint32_t parentAddress = 0U;
        if (!memory.read32(current + 8U, parentAddress)) {
            return fail(
                GuestExceptionRecordChainStatus32::unreadableRecord,
                "The nested exception-record link could not be read");
        }
        current = parentAddress;
    }

    result.status = GuestExceptionRecordChainStatus32::success;
    result.error.clear();
    return result;
}


bool buildGuestNestedAccessViolationPacket32(
    const cpu::ExecutionResult& execution,
    cpu::Memory32& memory,
    std::uint32_t exceptionRecordAddress,
    std::uint32_t contextAddress,
    const GuestExceptionPacket32& parentPacket,
    GuestExceptionPacket32& packet,
    std::string& error) {
    error.clear();
    std::uint32_t parentCode = 0U;
    std::uint32_t parentContextFlags = 0U;
    if (parentPacket.exceptionRecordAddress == 0U ||
        parentPacket.contextAddress == 0U ||
        (parentPacket.exceptionRecordAddress & 3U) != 0U ||
        (parentPacket.contextAddress & 3U) != 0U ||
        !memory.canRead(
            parentPacket.exceptionRecordAddress, kGuestExceptionRecord32Size) ||
        !memory.canRead(parentPacket.contextAddress, kGuestContext32Size) ||
        !memory.read32(parentPacket.exceptionRecordAddress, parentCode) ||
        !memory.read32(parentPacket.contextAddress, parentContextFlags) ||
        parentCode != parentPacket.exceptionCode ||
        parentContextFlags != kGuestContextI386Integer32) {
        error = "The parent exception packet is invalid or no longer readable";
        return false;
    }

    const auto parentChain = inspectGuestExceptionRecordChain32(
        memory, parentPacket.exceptionRecordAddress);
    if (!parentChain.valid()) {
        error = "The parent exception-record chain is invalid: " +
            parentChain.error;
        return false;
    }
    if (parentChain.recordCount >= kGuestExceptionMaximumNestedRecords32) {
        error = "The nested exception-record depth limit has been reached";
        return false;
    }

    for (std::size_t index = 0U;
         index < parentChain.recordCount; ++index) {
        const auto ancestor = parentChain.addresses[index];
        if (rangesOverlap(
                exceptionRecordAddress, kGuestExceptionRecord32Size,
                ancestor, kGuestExceptionRecord32Size) ||
            rangesOverlap(
                contextAddress, kGuestContext32Size,
                ancestor, kGuestExceptionRecord32Size)) {
            error = "The nested packet overlaps an active exception record";
            return false;
        }
    }
    if (rangesOverlap(
            exceptionRecordAddress, kGuestExceptionRecord32Size,
            parentPacket.contextAddress, kGuestContext32Size) ||
        rangesOverlap(
            contextAddress, kGuestContext32Size,
            parentPacket.contextAddress, kGuestContext32Size)) {
        error = "The nested packet overlaps the parent CONTEXT";
        return false;
    }

    if (!buildGuestAccessViolationPacket32(
            execution, memory, exceptionRecordAddress, contextAddress,
            packet, error)) {
        return false;
    }

    std::uint32_t flags = 0U;
    if (!memory.read32(exceptionRecordAddress + 4U, flags) ||
        !memory.write32(
            exceptionRecordAddress + 4U,
            flags | kGuestExceptionNestedCallFlag32) ||
        !memory.write32(
            exceptionRecordAddress + 8U,
            parentPacket.exceptionRecordAddress)) {
        error = "Could not publish the nested exception-record link";
        return false;
    }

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
    invocation.memoryFault = execution.memoryFault;
    if (execution.reason == cpu::StopReason::memoryAccessViolation &&
        execution.memoryFault.has_value()) {
        invocation.interruptedState = execution.state;
    }

    if (execution.reason != cpu::StopReason::completed ||
        execution.state.eip != kGuestSehHandlerReturnAddress32) {
        auto status =
            execution.reason == cpu::StopReason::instructionLimit
                ? GuestSehHandlerInvokeStatus32::instructionLimit
                : GuestSehHandlerInvokeStatus32::executionFailed;
        if (execution.reason == cpu::StopReason::memoryAccessViolation &&
            execution.memoryFault.has_value()) {
            status = GuestSehHandlerInvokeStatus32::guestMemoryFault;
        }
        const auto message = execution.error.empty()
            ? (status == GuestSehHandlerInvokeStatus32::guestMemoryFault
                   ? "The guest SEH handler raised a memory access violation"
                   : "The guest SEH handler did not return normally")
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



GuestSehHandlerInvokeResult32 resumeGuestSehHandler32(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    std::uint32_t tebAddress,
    const GuestSehHandlerInvokeResult32& interruptedInvocation,
    cpu::CpuState32 resumedState,
    std::span<const GuestCodeRegion32> codeRegions,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit) {
    auto invocation = interruptedInvocation;
    invocation.instructionsExecuted = 0U;
    invocation.memoryFault.reset();
    invocation.interruptedState.reset();
    invocation.error.clear();

    const auto fail = [&invocation](
        GuestSehHandlerInvokeStatus32 status,
        std::string message) {
        invocation.status = status;
        invocation.error = std::move(message);
        return invocation;
    };

    if (interruptedInvocation.status !=
            GuestSehHandlerInvokeStatus32::guestMemoryFault ||
        !interruptedInvocation.memoryFault.has_value() ||
        !interruptedInvocation.interruptedState.has_value() ||
        tebAddress == 0U || codeRegions.empty() ||
        codeRegions.size() > 4096U || instructionLimit == 0U ||
        instructionLimit > kGuestSehHandlerMaximumInstructionLimit32 ||
        !stack.valid() || !stack.usesMemory(memory) ||
        interruptedInvocation.dispatcherStateAddress < stack.base() ||
        interruptedInvocation.dispatcherStateAddress >
            std::numeric_limits<std::uint32_t>::max() - 4U ||
        !memory.canRead(interruptedInvocation.dispatcherStateAddress, 4U)) {
        return fail(
            GuestSehHandlerInvokeStatus32::invalidInput,
            "The interrupted SEH handler state or resume parameters are invalid");
    }

    const auto originalStackPointer =
        interruptedInvocation.dispatcherStateAddress + 4U;
    if (originalStackPointer < stack.base() ||
        originalStackPointer > stack.top() ||
        (originalStackPointer & 3U) != 0U) {
        return fail(
            GuestSehHandlerInvokeStatus32::stackFault,
            "The interrupted SEH handler's original stack pointer is invalid");
    }

    const auto resumedEsp = resumedState.registers[
        static_cast<std::size_t>(cpu::Register32::esp)];
    const bool executableResume = std::any_of(
        codeRegions.begin(), codeRegions.end(),
        [resumedState](const GuestCodeRegion32& region) {
            const auto end =
                static_cast<std::uint64_t>(region.base) + region.size;
            return region.size != 0U && resumedState.eip >= region.base &&
                static_cast<std::uint64_t>(resumedState.eip) < end;
        });
    if (!executableResume || !memory.canExecute(resumedState.eip, 1U) ||
        resumedEsp < stack.base() || resumedEsp > originalStackPointer ||
        (resumedEsp & 3U) != 0U ||
        !stack.setStackPointer(resumedEsp)) {
        static_cast<void>(stack.setStackPointer(originalStackPointer));
        return fail(
            GuestSehHandlerInvokeStatus32::stackFault,
            "The nested CONTEXT does not resume inside the interrupted handler stack and code");
    }

    resumedState.fsBase = tebAddress;
    const auto execution = run32WithApiDispatch(
        memory, stack, codeRegions, resumedState, dispatcher,
        kGuestSehHandlerReturnAddress32, instructionLimit);
    invocation.state = execution.state;
    invocation.instructionsExecuted = execution.instructionsExecuted;
    invocation.memoryFault = execution.memoryFault;

    const auto restoreStack = [&]() {
        if (!stack.setStackPointer(originalStackPointer)) {
            invocation.status = GuestSehHandlerInvokeStatus32::stackFault;
            invocation.error =
                "Could not restore the interrupted handler stack after nested dispatch";
            return false;
        }
        invocation.state.registers[
            static_cast<std::size_t>(cpu::Register32::esp)] =
            originalStackPointer;
        return true;
    };

    if (execution.reason != cpu::StopReason::completed ||
        execution.state.eip != kGuestSehHandlerReturnAddress32) {
        auto status =
            execution.reason == cpu::StopReason::instructionLimit
                ? GuestSehHandlerInvokeStatus32::instructionLimit
                : GuestSehHandlerInvokeStatus32::executionFailed;
        if (execution.reason == cpu::StopReason::memoryAccessViolation &&
            execution.memoryFault.has_value()) {
            status = GuestSehHandlerInvokeStatus32::guestMemoryFault;
            invocation.interruptedState = execution.state;
        }
        const auto message = execution.error.empty()
            ? (status == GuestSehHandlerInvokeStatus32::guestMemoryFault
                   ? "The resumed SEH handler raised another memory access violation"
                   : "The resumed SEH handler did not return normally")
            : execution.error;
        static_cast<void>(restoreStack());
        invocation.status = status;
        invocation.error = message;
        return invocation;
    }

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
            "The resumed SEH handler returned with an unexpected guest stack pointer");
    }

    if (!memory.read32(
            interruptedInvocation.dispatcherStateAddress,
            invocation.dispatcherValue)) {
        static_cast<void>(restoreStack());
        return fail(
            GuestSehHandlerInvokeStatus32::stackFault,
            "The resumed handler dispatcher-state slot could not be read");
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
            "The resumed SEH handler returned an invalid EXCEPTION_DISPOSITION (EAX=" +
                std::to_string(invocation.rawDisposition) + ", EIP=" +
                std::to_string(execution.state.eip) + ")");
    }

    invocation.status = GuestSehHandlerInvokeStatus32::success;
    invocation.error.clear();
    return invocation;
}


GuestSehUnwindExecutionResult32 executeGuestSehUnwindHandlers32(
    cpu::Memory32& memory,
    cpu::Stack32& stack,
    const GuestSehUnwindPlan32& plan,
    const GuestExceptionPacket32& packet,
    std::span<const GuestCodeRegion32> codeRegions,
    cpu::CpuState32 initialState,
    const GuestApiDispatcher& dispatcher,
    std::uint64_t instructionLimit,
    const GuestSehUnwindFaultRecoveryCallback32& recoverHandlerFault) {
    GuestSehUnwindExecutionResult32 result{};
    result.state = initialState;

    const auto fail = [&result](
        GuestSehUnwindExecutionStatus32 status,
        const char* message) {
        result.status = status;
        result.error = message;
        return result;
    };

    if (!plan.valid() || plan.tebAddress == 0U ||
        plan.chainFrameCount > kGuestSehMaximumFrames32 ||
        plan.removedFrameCount > plan.chainFrameCount ||
        codeRegions.empty() || instructionLimit == 0U ||
        !stack.valid() || !stack.usesMemory(memory)) {
        return fail(
            GuestSehUnwindExecutionStatus32::invalidPlan,
            "The SEH unwind plan, code regions, stack, or instruction budget is invalid");
    }

    const auto chain = inspectGuestSehChain32(
        memory, plan.tebAddress, kGuestSehMaximumFrames32);
    if (!chain.valid() || chain.frameCount != plan.chainFrameCount) {
        return fail(
            GuestSehUnwindExecutionStatus32::invalidPlan,
            "The active SEH chain no longer matches the prepared unwind plan");
    }
    for (std::size_t index = 0U; index < chain.frameCount; ++index) {
        const auto& actual = chain.frames[index];
        const auto& expected = plan.chainFrames[index];
        if (actual.frameAddress != expected.frameAddress ||
            actual.next != expected.next ||
            actual.handler != expected.handler) {
            return fail(
                GuestSehUnwindExecutionStatus32::invalidPlan,
                "An active SEH registration changed after unwind planning");
        }
    }
    if (plan.targetFrame == kGuestSehNoExceptionList32) {
        if (plan.removedFrameCount != chain.frameCount) {
            return fail(
                GuestSehUnwindExecutionStatus32::invalidPlan,
                "The full-chain unwind boundary is inconsistent");
        }
    } else if (plan.removedFrameCount >= chain.frameCount ||
               chain.frames[plan.removedFrameCount].frameAddress !=
                   plan.targetFrame) {
        return fail(
            GuestSehUnwindExecutionStatus32::invalidPlan,
            "The target frame is not at the prepared unwind boundary");
    }

    std::uint32_t exceptionCode = 0U;
    std::uint32_t exceptionFlags = 0U;
    std::uint32_t contextFlags = 0U;
    if (packet.exceptionRecordAddress == 0U ||
        packet.contextAddress == 0U ||
        packet.exceptionRecordAddress >
            std::numeric_limits<std::uint32_t>::max() - 4U ||
        !memory.canRead(
            packet.exceptionRecordAddress, kGuestExceptionRecord32Size) ||
        !memory.canWrite(
            packet.exceptionRecordAddress, kGuestExceptionRecord32Size) ||
        !memory.canRead(packet.contextAddress, kGuestContext32Size) ||
        !memory.canWrite(packet.contextAddress, kGuestContext32Size) ||
        !memory.read32(packet.exceptionRecordAddress, exceptionCode) ||
        !memory.read32(packet.exceptionRecordAddress + 4U, exceptionFlags) ||
        !memory.read32(packet.contextAddress, contextFlags) ||
        exceptionCode != packet.exceptionCode ||
        contextFlags != kGuestContextI386Integer32) {
        return fail(
            GuestSehUnwindExecutionStatus32::invalidPacket,
            "The guest EXCEPTION_RECORD or writable CONTEXT is invalid");
    }

    exceptionFlags |= kGuestExceptionUnwindingFlag32;
    if (plan.targetFrame == kGuestSehNoExceptionList32) {
        exceptionFlags |= kGuestExceptionExitUnwindFlag32;
    }
    if (!memory.write32(
            packet.exceptionRecordAddress + 4U, exceptionFlags)) {
        return fail(
            GuestSehUnwindExecutionStatus32::invalidPacket,
            "Could not set EXCEPTION_UNWINDING flags in the guest record");
    }

    auto state = initialState;
    struct CollidedTransition32 {
        std::size_t handlerIndex{0U};
        std::size_t dispatcherFrameIndex{0U};
    };
    std::array<CollidedTransition32, kGuestSehMaximumFrames32>
        collidedTransitions{};
    std::size_t collidedTransitionCount = 0U;
    std::size_t index = 0U;
    while (index < plan.removedFrameCount) {
        if (result.instructionsExecuted >= instructionLimit) {
            result.state = state;
            return fail(
                GuestSehUnwindExecutionStatus32::instructionLimit,
                "The shared SEH unwind instruction budget was exhausted");
        }
        const auto remaining = instructionLimit - result.instructionsExecuted;
        const auto handlerLimit = std::min(
            remaining, kGuestSehHandlerMaximumInstructionLimit32);
        auto invocation = invokeGuestSehHandler32(
            memory, stack, plan.tebAddress, plan.chainFrames[index],
            packet, codeRegions, state, dispatcher, handlerLimit);
        result.instructionsExecuted += invocation.instructionsExecuted;
        result.state = invocation.state;

        if (invocation.status ==
                GuestSehHandlerInvokeStatus32::guestMemoryFault &&
            recoverHandlerFault) {
            const auto remainingRecoveryBudget =
                result.instructionsExecuted < instructionLimit
                    ? instructionLimit - result.instructionsExecuted
                    : 0U;
            auto recovery = recoverHandlerFault(
                index, invocation, remainingRecoveryBudget);
            if (recovery.instructionsExecuted > remainingRecoveryBudget ||
                (recovery.recovered &&
                 recovery.invocation.instructionsExecuted >
                    remainingRecoveryBudget -
                        recovery.instructionsExecuted)) {
                result.status =
                    GuestSehUnwindExecutionStatus32::instructionLimit;
                result.state = invocation.interruptedState.has_value()
                    ? *invocation.interruptedState
                    : invocation.state;
                result.error =
                    "The nested unwind exception dispatcher exceeded the shared instruction budget";
                return result;
            }
            result.instructionsExecuted += recovery.instructionsExecuted;
            result.nestedHandlersInvoked += recovery.handlersInvoked;
            if (!recovery.recovered ||
                !recovery.invocation.succeeded()) {
                result.state = invocation.interruptedState.has_value()
                    ? *invocation.interruptedState
                    : invocation.state;
                result.nestedExceptionsRecovered +=
                    recovery.nestedExceptionsRecovered;
                result.status = recovery.failureStatus;
                result.error = recovery.error.empty()
                    ? (invocation.error.empty()
                        ? "A fault in an unwind callback could not be recovered"
                        : invocation.error)
                    : recovery.error;
                return result;
            }
            invocation = std::move(recovery.invocation);
            result.instructionsExecuted += invocation.instructionsExecuted;
            result.nestedExceptionsRecovered +=
                recovery.nestedExceptionsRecovered;
            result.state = invocation.state;
        }

        if (!invocation.succeeded()) {
            result.status =
                invocation.status ==
                        GuestSehHandlerInvokeStatus32::instructionLimit
                    ? GuestSehUnwindExecutionStatus32::instructionLimit
                    : GuestSehUnwindExecutionStatus32::handlerFailure;
            result.error = invocation.error;
            return result;
        }
        ++result.handlersInvoked;
        state = invocation.state;

        if (invocation.disposition ==
            GuestSehHandlerDisposition32::continueSearch) {
            ++index;
            continue;
        }
        if (invocation.disposition !=
            GuestSehHandlerDisposition32::collidedUnwind) {
            result.status =
                GuestSehUnwindExecutionStatus32::unsupportedDisposition;
            result.error =
                "Only ExceptionContinueSearch or a validated ExceptionCollidedUnwind is supported during bounded unwind callbacks";
            return result;
        }

        std::size_t dispatcherFrameIndex = plan.removedFrameCount;
        for (std::size_t candidate = 0U;
             candidate < plan.removedFrameCount; ++candidate) {
            if (plan.chainFrames[candidate].frameAddress ==
                invocation.dispatcherValue) {
                dispatcherFrameIndex = candidate;
                break;
            }
        }
        if (dispatcherFrameIndex == plan.removedFrameCount) {
            result.status =
                GuestSehUnwindExecutionStatus32::invalidDispatcherState;
            result.error =
                "ExceptionCollidedUnwind returned a dispatcher frame outside the removed SEH unwind range";
            return result;
        }

        for (std::size_t prior = 0U;
             prior < collidedTransitionCount; ++prior) {
            if (collidedTransitions[prior].handlerIndex == index &&
                collidedTransitions[prior].dispatcherFrameIndex ==
                    dispatcherFrameIndex) {
                result.status =
                    GuestSehUnwindExecutionStatus32::invalidDispatcherState;
                result.error =
                    "The collided-unwind dispatcher repeated a previously visited transition";
                return result;
            }
        }
        if (collidedTransitionCount >= collidedTransitions.size()) {
            result.status =
                GuestSehUnwindExecutionStatus32::invalidDispatcherState;
            result.error =
                "The collided-unwind restart limit was exceeded";
            return result;
        }
        collidedTransitions[collidedTransitionCount++] =
            CollidedTransition32{index, dispatcherFrameIndex};
        ++result.collidedUnwindRestarts;

        // The dispatcher pointer identifies a registration whose unwind was
        // already active. Continue immediately after that frame.
        index = dispatcherFrameIndex + 1U;
    }

    if (!applyGuestSehUnwind32(memory, plan, result.error)) {
        result.status = GuestSehUnwindExecutionStatus32::commitFailed;
        return result;
    }

    result.state = state;
    result.status = GuestSehUnwindExecutionStatus32::success;
    result.error.clear();
    return result;
}

} // namespace wincompat::runtime
