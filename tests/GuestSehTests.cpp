#include "wincompat/runtime/GuestProcessEnvironment.hpp"
#include "wincompat/runtime/GuestSeh.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string>

namespace {

using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::runtime::GuestSehChainStatus32;
using wincompat::runtime::inspectGuestSehChain32;
using wincompat::runtime::kGuestSehNoExceptionList32;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

} // namespace

int main() {
    bool ok = true;
    Memory32 memory(128U * 1024U);
    constexpr std::uint32_t teb = 0x7FFDD000U;
    constexpr std::uint32_t stackBase = 0x70010000U;
    constexpr std::uint32_t stackLimit = 0x70000000U;
    constexpr std::uint32_t firstFrame = 0x7000F000U;
    constexpr std::uint32_t secondFrame = 0x7000F100U;
    constexpr std::uint32_t thirdFrame = 0x7000F200U;
    constexpr std::uint32_t codeBase = 0x00400000U;
    wincompat::cpu::Stack32 handlerStack(
        memory, stackLimit, stackBase - stackLimit);

    ok &= expect(
        handlerStack.valid() &&
            memory.map(teb, 0x1000U,
                       MemoryPermissions{true, true, false}) &&
            memory.map(codeBase, 0x1000U,
                       MemoryPermissions{true, false, true}),
        "maps a TEB, thread stack and executable handler region");

    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            firstFrame) &&
            memory.write32(
                teb + wincompat::runtime::kGuestTeb32StackBaseOffset,
                stackBase) &&
            memory.write32(
                teb + wincompat::runtime::kGuestTeb32StackLimitOffset,
                stackLimit),
        "initializes the TEB exception-list head and stack bounds");

    ok &= expect(
        memory.write32(firstFrame, secondFrame) &&
            memory.write32(firstFrame + 4U, codeBase + 0x10U) &&
            memory.write32(secondFrame, kGuestSehNoExceptionList32) &&
            memory.write32(secondFrame + 4U, codeBase + 0x20U),
        "writes a two-record SEH chain");

    const auto valid = inspectGuestSehChain32(memory, teb);
    ok &= expect(
        valid.valid() && valid.frameCount == 2U &&
            valid.frames[0].frameAddress == firstFrame &&
            valid.frames[0].next == secondFrame &&
            valid.frames[0].handler == codeBase + 0x10U &&
            valid.frames[1].frameAddress == secondFrame &&
            valid.frames[1].next == kGuestSehNoExceptionList32 &&
            valid.frames[1].handler == codeBase + 0x20U,
        "reads a valid chain in registration order");

    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            kGuestSehNoExceptionList32) &&
            inspectGuestSehChain32(memory, teb).valid() &&
            inspectGuestSehChain32(memory, teb).frameCount == 0U,
        "accepts an empty SEH chain");

    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            firstFrame),
        "restores the two-frame chain after the empty-chain test");

    const auto unwindToOuter =
        wincompat::runtime::prepareGuestSehUnwind32(
            memory, teb, secondFrame);
    ok &= expect(
        unwindToOuter.valid() &&
            unwindToOuter.originalHead == firstFrame &&
            unwindToOuter.targetFrame == secondFrame &&
            unwindToOuter.removedFrameCount == 1U &&
            unwindToOuter.chainFrameCount == 2U &&
            inspectGuestSehChain32(memory, teb).frameCount == 2U,
        "prepares a one-frame unwind without mutating the active chain");

    std::string unwindError;
    ok &= expect(
        wincompat::runtime::applyGuestSehUnwind32(
            memory, unwindToOuter, unwindError) &&
            unwindError.empty(),
        "commits the planned unwind to the outer registration frame");
    std::uint32_t activeExceptionList = 0U;
    ok &= expect(
        memory.read32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            activeExceptionList) &&
            activeExceptionList == secondFrame &&
            inspectGuestSehChain32(memory, teb).frameCount == 1U,
        "updates TEB.ExceptionList while retaining the target frame");

    ok &= expect(
        !wincompat::runtime::applyGuestSehUnwind32(
            memory, unwindToOuter, unwindError) &&
            !unwindError.empty(),
        "rejects replay of a stale unwind plan");

    const auto missingTarget =
        wincompat::runtime::prepareGuestSehUnwind32(
            memory, teb, secondFrame + 0x20U);
    ok &= expect(
        missingTarget.status ==
            wincompat::runtime::GuestSehUnwindPlanStatus32::targetNotFound &&
            memory.read32(
                teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                activeExceptionList) &&
            activeExceptionList == secondFrame,
        "rejects an unwind target that is not in the active chain");

    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            firstFrame),
        "restores the two-frame chain for a full-unwind test");
    const auto unwindAll =
        wincompat::runtime::prepareGuestSehUnwind32(
            memory, teb, kGuestSehNoExceptionList32);
    ok &= expect(
        unwindAll.valid() && unwindAll.removedFrameCount == 2U &&
            wincompat::runtime::applyGuestSehUnwind32(
                memory, unwindAll, unwindError) &&
            memory.read32(
                teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                activeExceptionList) &&
            activeExceptionList == kGuestSehNoExceptionList32,
        "supports an explicit bounded unwind of the complete chain");

    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            stackBase) &&
            inspectGuestSehChain32(memory, teb).status ==
                GuestSehChainStatus32::invalidFrame,
        "rejects registration records outside the thread stack");

    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            firstFrame) &&
            memory.write32(firstFrame, firstFrame) &&
            inspectGuestSehChain32(memory, teb).status ==
                GuestSehChainStatus32::cycleDetected,
        "detects a cyclic SEH chain");

    ok &= expect(
        memory.write32(firstFrame, secondFrame) &&
            memory.write32(secondFrame, kGuestSehNoExceptionList32) &&
            inspectGuestSehChain32(memory, teb, 1U).status ==
                GuestSehChainStatus32::frameLimitExceeded,
        "enforces a caller-selected frame limit");

    ok &= expect(
        memory.write32(firstFrame, kGuestSehNoExceptionList32) &&
            memory.write32(firstFrame + 4U, stackLimit + 0x200U) &&
            memory.write32(
                teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                firstFrame) &&
            inspectGuestSehChain32(memory, teb).status ==
                GuestSehChainStatus32::invalidHandler,
        "rejects handlers outside executable guest memory");

    ok &= expect(
        inspectGuestSehChain32(memory, 0x7FFDC000U).status ==
            GuestSehChainStatus32::invalidTeb,
        "rejects an unmapped TEB");

    ok &= expect(
        inspectGuestSehChain32(memory, teb, 0U).status ==
            GuestSehChainStatus32::invalidLimit,
        "rejects a zero frame limit");


    constexpr std::uint32_t recordAddress = 0x72000000U;
    constexpr std::uint32_t contextAddress = 0x73000000U;
    ok &= expect(
        memory.map(recordAddress, 0x1000U,
                   MemoryPermissions{true, true, false}) &&
            memory.map(contextAddress, 0x1000U,
                       MemoryPermissions{true, true, false}),
        "maps writable guest exception-record and context buffers");

    wincompat::cpu::ExecutionResult faultExecution{};
    faultExecution.reason =
        wincompat::cpu::StopReason::memoryAccessViolation;
    faultExecution.state.registers[
        static_cast<std::size_t>(wincompat::cpu::Register32::eax)] =
        0x11111111U;
    faultExecution.state.registers[
        static_cast<std::size_t>(wincompat::cpu::Register32::ecx)] =
        0x22222222U;
    faultExecution.state.registers[
        static_cast<std::size_t>(wincompat::cpu::Register32::edx)] =
        0x33333333U;
    faultExecution.state.registers[
        static_cast<std::size_t>(wincompat::cpu::Register32::ebx)] =
        0x44444444U;
    faultExecution.state.registers[
        static_cast<std::size_t>(wincompat::cpu::Register32::esp)] =
        0x7000F000U;
    faultExecution.state.registers[
        static_cast<std::size_t>(wincompat::cpu::Register32::ebp)] =
        0x7000F100U;
    faultExecution.state.registers[
        static_cast<std::size_t>(wincompat::cpu::Register32::esi)] =
        0x66666666U;
    faultExecution.state.registers[
        static_cast<std::size_t>(wincompat::cpu::Register32::edi)] =
        0x77777777U;
    faultExecution.state.eip = 0x00401234U;
    faultExecution.state.eflags = 0x00000202U;
    faultExecution.memoryFault =
        wincompat::cpu::MemoryAccessFault32{
            0x00401234U, 0xDEADBEEFU,
            wincompat::cpu::MemoryAccessKind32::read, false};

    wincompat::runtime::GuestExceptionPacket32 packet{};
    std::string packetError;
    ok &= expect(
        wincompat::runtime::buildGuestAccessViolationPacket32(
            faultExecution, memory, recordAddress, contextAddress,
            packet, packetError) &&
            packetError.empty() &&
            packet.exceptionRecordAddress == recordAddress &&
            packet.contextAddress == contextAddress &&
            packet.exceptionCode ==
                wincompat::runtime::kGuestExceptionAccessViolation32 &&
            packet.exceptionAddress == 0x00401234U &&
            packet.accessType == 0U &&
            packet.faultAddress == 0xDEADBEEFU,
        "builds an x86 access-violation packet for a read fault");

    std::uint32_t value = 0U;
    ok &= expect(
        memory.read32(recordAddress, value) &&
            value == wincompat::runtime::kGuestExceptionAccessViolation32 &&
            memory.read32(recordAddress + 12U, value) &&
            value == 0x00401234U &&
            memory.read32(recordAddress + 16U, value) &&
            value == 2U &&
            memory.read32(recordAddress + 20U, value) &&
            value == 0U &&
            memory.read32(recordAddress + 24U, value) &&
            value == 0xDEADBEEFU,
        "serializes EXCEPTION_RECORD32 access-violation fields");

    ok &= expect(
        memory.read32(contextAddress, value) &&
            value == wincompat::runtime::kGuestContextI386Integer32 &&
            memory.read32(contextAddress + 156U, value) &&
            value == 0x77777777U &&
            memory.read32(contextAddress + 160U, value) &&
            value == 0x66666666U &&
            memory.read32(contextAddress + 164U, value) &&
            value == 0x44444444U &&
            memory.read32(contextAddress + 176U, value) &&
            value == 0x11111111U &&
            memory.read32(contextAddress + 184U, value) &&
            value == 0x00401234U &&
            memory.read32(contextAddress + 192U, value) &&
            value == 0x00000202U &&
            memory.read32(contextAddress + 196U, value) &&
            value == 0x7000F000U,
        "serializes the x86 CONTEXT32 control and integer register fields");

    faultExecution.memoryFault->access =
        wincompat::cpu::MemoryAccessKind32::write;
    ok &= expect(
        wincompat::runtime::buildGuestAccessViolationPacket32(
            faultExecution, memory, recordAddress, contextAddress,
            packet, packetError) &&
            packet.accessType == 1U &&
            memory.read32(recordAddress + 20U, value) && value == 1U,
        "encodes a write access violation as parameter one");

    faultExecution.memoryFault->access =
        wincompat::cpu::MemoryAccessKind32::execute;
    ok &= expect(
        wincompat::runtime::buildGuestAccessViolationPacket32(
            faultExecution, memory, recordAddress, contextAddress,
            packet, packetError) &&
            packet.accessType == 8U &&
            memory.read32(recordAddress + 20U, value) && value == 8U,
        "encodes an execute access violation as parameter eight");

    ok &= expect(
        !wincompat::runtime::buildGuestAccessViolationPacket32(
            faultExecution, memory, recordAddress, recordAddress + 4U,
            packet, packetError) &&
            !packetError.empty(),
        "rejects overlapping exception packet buffers");

    auto nonFaultExecution = faultExecution;
    nonFaultExecution.reason = wincompat::cpu::StopReason::completed;
    ok &= expect(
        !wincompat::runtime::buildGuestAccessViolationPacket32(
            nonFaultExecution, memory, recordAddress, contextAddress,
            packet, packetError),
        "rejects execution results that do not carry a memory fault");

    ok &= expect(
        wincompat::runtime::buildGuestAccessViolationPacket32(
            faultExecution, memory, recordAddress, contextAddress,
            packet, packetError) &&
            packet.exceptionRecordAddress == recordAddress &&
            packet.contextAddress == contextAddress,
        "rebuilds a valid access-violation packet after invalid-input tests");

    constexpr std::uint32_t nestedRecordAddress1 = recordAddress + 0x100U;
    constexpr std::uint32_t nestedRecordAddress2 = recordAddress + 0x200U;
    constexpr std::uint32_t nestedContextAddress1 = contextAddress + 0x400U;
    constexpr std::uint32_t nestedContextAddress2 = contextAddress + 0x800U;
    wincompat::runtime::GuestExceptionPacket32 nestedPacket1{};
    wincompat::runtime::GuestExceptionPacket32 nestedPacket2{};
    std::string nestedPacketError;
    ok &= expect(
        wincompat::runtime::buildGuestNestedAccessViolationPacket32(
            faultExecution, memory, nestedRecordAddress1,
            nestedContextAddress1, packet, nestedPacket1,
            nestedPacketError) &&
            memory.read32(nestedRecordAddress1 + 4U, value) &&
            (value & wincompat::runtime::kGuestExceptionNestedCallFlag32) != 0U &&
            memory.read32(nestedRecordAddress1 + 8U, value) &&
            value == recordAddress,
        "links a nested exception record to its readable parent packet");

    ok &= expect(
        wincompat::runtime::buildGuestNestedAccessViolationPacket32(
            faultExecution, memory, nestedRecordAddress2,
            nestedContextAddress2, nestedPacket1, nestedPacket2,
            nestedPacketError),
        "builds a second nested exception record without overwriting its parent");

    const auto nestedChain =
        wincompat::runtime::inspectGuestExceptionRecordChain32(
            memory, nestedRecordAddress2);
    ok &= expect(
        nestedChain.valid() && nestedChain.recordCount == 3U &&
            nestedChain.addresses[0] == nestedRecordAddress2 &&
            nestedChain.addresses[1] == nestedRecordAddress1 &&
            nestedChain.addresses[2] == recordAddress,
        "validates a bounded three-record nested exception chain");

    ok &= expect(
        wincompat::runtime::inspectGuestExceptionRecordChain32(
            memory, nestedRecordAddress2, 2U).status ==
                wincompat::runtime::GuestExceptionRecordChainStatus32::
                    recordLimitExceeded,
        "rejects nested exception chains that exceed the requested depth");

    ok &= expect(
        memory.write32(recordAddress + 8U, nestedRecordAddress2) &&
            wincompat::runtime::inspectGuestExceptionRecordChain32(
                memory, nestedRecordAddress2).status ==
                wincompat::runtime::GuestExceptionRecordChainStatus32::
                    cycleDetected &&
            memory.write32(recordAddress + 8U, 0U),
        "detects a nested exception-record cycle without changing the chain");

    ok &= expect(
        memory.write32(recordAddress + 8U, recordAddress + 0x40U) &&
            wincompat::runtime::inspectGuestExceptionRecordChain32(
                memory, nestedRecordAddress2).status ==
                wincompat::runtime::GuestExceptionRecordChainStatus32::
                    invalidRecordAddress &&
            memory.write32(recordAddress + 8U, 0U),
        "rejects partially overlapping exception records in the parent chain");

    wincompat::runtime::GuestExceptionPacket32 invalidParent{};
    ok &= expect(
        !wincompat::runtime::buildGuestNestedAccessViolationPacket32(
            faultExecution, memory, recordAddress + 0x300U,
            contextAddress + 0x300U, invalidParent, nestedPacket1,
            nestedPacketError) &&
            !nestedPacketError.empty(),
        "rejects nested packets whose parent exception context is invalid");

    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            firstFrame) &&
            memory.write32(firstFrame, kGuestSehNoExceptionList32) &&
            memory.write32(firstFrame + 4U, codeBase + 0x10U),
        "restores a valid active SEH registration frame");

    const auto activeChain = inspectGuestSehChain32(memory, teb);
    ok &= expect(
        activeChain.valid() && activeChain.frameCount == 1U,
        "prepares one active frame for handler invocation");

    wincompat::runtime::GuestApiDispatcher apiDispatcher;
    const std::array<wincompat::runtime::GuestCodeRegion32, 1U>
        handlerRegions{{{codeBase, 0x1000U}}};

    const auto installHandlerCode = [&memory](
        const std::uint8_t* code, std::size_t size) {
        if (!memory.protect(
                codeBase, 0x1000U,
                MemoryPermissions{true, true, false})) {
            return false;
        }
        const bool written = memory.writeBytes(
            codeBase + 0x10U, std::span<const std::uint8_t>(code, size));
        const bool protectedCode = memory.protect(
            codeBase, 0x1000U,
            MemoryPermissions{true, false, true});
        return written && protectedCode;
    };

    // Reads all four arguments from their x86 stack positions before returning
    // ExceptionContinueSearch with stdcall-style argument cleanup.
    const std::array<std::uint8_t, 34U> inspectArgumentsAndSearch{
        0x8BU, 0x44U, 0x24U, 0x04U,       // mov eax, [esp+4]  (record)
        0x8BU, 0x00U,                    // mov eax, [eax]    (ExceptionCode)
        0x89U, 0xC6U,                    // mov esi, eax      (save exception code)
        0x8BU, 0x7CU, 0x24U, 0x08U,       // mov edi, [esp+8]  (frame)
        0x8BU, 0x3FU,                    // mov edi, [edi]    (Next)
        0x8BU, 0x4CU, 0x24U, 0x0CU,       // mov ecx, [esp+12] (context)
        0x8BU, 0x09U,                    // mov ecx, [ecx]    (ContextFlags)
        0x8BU, 0x54U, 0x24U, 0x10U,       // mov edx, [esp+16] (dispatcher slot)
        0x8BU, 0x12U,                    // mov edx, [edx]
        0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, // mov eax, 1
        0xC2U, 0x10U, 0x00U              // ret 16
    };
    ok &= expect(
        installHandlerCode(
            inspectArgumentsAndSearch.data(),
            inspectArgumentsAndSearch.size()),
        "installs an x86 handler that inspects its four arguments");

    if (activeChain.valid() && activeChain.frameCount == 1U) {
        const auto firstInvocation =
            wincompat::runtime::invokeGuestSehHandler32(
                memory, handlerStack, teb, activeChain.frames[0], packet,
                handlerRegions, wincompat::cpu::CpuState32{},
                apiDispatcher, 100U);
        ok &= expect(
            firstInvocation.succeeded() &&
                firstInvocation.disposition ==
                    wincompat::runtime::GuestSehHandlerDisposition32::
                        continueSearch &&
                firstInvocation.rawDisposition == 1U &&
                firstInvocation.dispatcherValue ==
                    kGuestSehNoExceptionList32 &&
                firstInvocation.dispatcherStateAddress >= stackLimit &&
                firstInvocation.dispatcherStateAddress < stackBase &&
                firstInvocation.state.registers[
                    static_cast<std::size_t>(
                        wincompat::cpu::Register32::esi)] ==
                    wincompat::runtime::kGuestExceptionAccessViolation32 &&
                firstInvocation.state.registers[
                    static_cast<std::size_t>(
                        wincompat::cpu::Register32::edi)] ==
                    kGuestSehNoExceptionList32 &&
                firstInvocation.state.registers[
                    static_cast<std::size_t>(
                        wincompat::cpu::Register32::ecx)] ==
                    wincompat::runtime::kGuestContextI386Integer32 &&
                firstInvocation.state.registers[
                    static_cast<std::size_t>(
                        wincompat::cpu::Register32::edx)] ==
                    kGuestSehNoExceptionList32 &&
                firstInvocation.state.fsBase == teb &&
                handlerStack.stackPointer() == handlerStack.top(),
            "invokes a validated x86 SEH handler with the four arguments and stdcall cleanup");

        const std::array<std::uint8_t, 6U> continueExecutionCdecl{
            0xB8U, 0x00U, 0x00U, 0x00U, 0x00U, // mov eax, 0
            0xC3U                              // ret (caller cleanup)
        };
        ok &= expect(
            installHandlerCode(
                continueExecutionCdecl.data(),
                continueExecutionCdecl.size()),
            "installs a cdecl-style handler");
        const auto cdeclInvocation =
            wincompat::runtime::invokeGuestSehHandler32(
                memory, handlerStack, teb, activeChain.frames[0], packet,
                handlerRegions, wincompat::cpu::CpuState32{},
                apiDispatcher, 100U);
        ok &= expect(
            cdeclInvocation.succeeded() &&
                cdeclInvocation.disposition ==
                    wincompat::runtime::GuestSehHandlerDisposition32::
                        continueExecution &&
                cdeclInvocation.rawDisposition == 0U &&
                handlerStack.stackPointer() == handlerStack.top(),
            "accepts ExceptionContinueExecution and cdecl stack cleanup");

        const std::array<std::uint8_t, 8U> invalidDisposition{
            0xB8U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, // mov eax, -1
            0xC2U, 0x10U, 0x00U                // ret 16
        };
        ok &= expect(
            installHandlerCode(
                invalidDisposition.data(), invalidDisposition.size()),
            "installs a handler with an invalid disposition");
        const auto invalidInvocation =
            wincompat::runtime::invokeGuestSehHandler32(
                memory, handlerStack, teb, activeChain.frames[0], packet,
                handlerRegions, wincompat::cpu::CpuState32{},
                apiDispatcher, 100U);
        ok &= expect(
            invalidInvocation.status ==
                    wincompat::runtime::GuestSehHandlerInvokeStatus32::
                        invalidDisposition &&
                handlerStack.stackPointer() == handlerStack.top(),
            "rejects handler return values outside EXCEPTION_DISPOSITION");

        const std::array<std::uint8_t, 8U> boundedHandler{
            0xB8U, 0x01U, 0x00U, 0x00U, 0x00U, // mov eax, 1
            0xC2U, 0x10U, 0x00U                // ret 16
        };
        ok &= expect(
            installHandlerCode(
                boundedHandler.data(), boundedHandler.size()),
            "installs a handler for instruction-budget validation");
        const auto limitedInvocation =
            wincompat::runtime::invokeGuestSehHandler32(
                memory, handlerStack, teb, activeChain.frames[0], packet,
                handlerRegions, wincompat::cpu::CpuState32{},
                apiDispatcher, 1U);
        ok &= expect(
            limitedInvocation.status ==
                    wincompat::runtime::GuestSehHandlerInvokeStatus32::
                        instructionLimit &&
                handlerStack.stackPointer() == handlerStack.top(),
            "bounds handler execution and restores the guest stack on exhaustion");

        const std::array<std::uint8_t, 6U> faultingHandler{
            0x8BU, 0x05U, 0xEFU, 0xBEU, 0xADU, 0xDEU // mov eax, [0xDEADBEEF]
        };
        ok &= expect(
            installHandlerCode(faultingHandler.data(), faultingHandler.size()),
            "installs a handler that faults on a guest memory read");
        const auto faultingInvocation =
            wincompat::runtime::invokeGuestSehHandler32(
                memory, handlerStack, teb, activeChain.frames[0], packet,
                handlerRegions, wincompat::cpu::CpuState32{},
                apiDispatcher, 100U);
        ok &= expect(
            faultingInvocation.status ==
                    wincompat::runtime::GuestSehHandlerInvokeStatus32::guestMemoryFault &&
                faultingInvocation.memoryFault.has_value() &&
                faultingInvocation.memoryFault->instructionAddress == codeBase + 0x10U &&
                faultingInvocation.memoryFault->faultAddress == 0xDEADBEEFU &&
                faultingInvocation.memoryFault->access ==
                    wincompat::cpu::MemoryAccessKind32::read &&
                handlerStack.stackPointer() == handlerStack.top(),
            "preserves a handler-side access violation and restores its call stack");

        // Unwind from the inner frame to the outer frame. The inner handler
        // must see EXCEPTION_UNWINDING and return ContinueSearch.
        ok &= expect(
            memory.write32(firstFrame, secondFrame) &&
                memory.write32(secondFrame, kGuestSehNoExceptionList32) &&
                memory.write32(secondFrame + 4U, codeBase + 0x20U) &&
                installHandlerCode(
                    boundedHandler.data(), boundedHandler.size()),
            "prepares two active frames and a ContinueSearch unwind handler");
        const auto unwindPlan =
            wincompat::runtime::prepareGuestSehUnwind32(
                memory, teb, secondFrame);
        const auto unwindExecution =
            wincompat::runtime::executeGuestSehUnwindHandlers32(
                memory, handlerStack, unwindPlan, packet, handlerRegions,
                wincompat::cpu::CpuState32{}, apiDispatcher, 100U);
        std::uint32_t unwindFlags = 0U;
        std::uint32_t unwindHead = 0U;
        ok &= expect(
            unwindExecution.succeeded() &&
                unwindExecution.handlersInvoked == 1U &&
                unwindExecution.instructionsExecuted != 0U &&
                memory.read32(recordAddress + 4U, unwindFlags) &&
                (unwindFlags &
                    wincompat::runtime::kGuestExceptionUnwindingFlag32) != 0U &&
                (unwindFlags &
                    wincompat::runtime::kGuestExceptionExitUnwindFlag32) == 0U &&
                memory.read32(
                    teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    unwindHead) &&
                unwindHead == secondFrame &&
                handlerStack.stackPointer() == handlerStack.top(),
            "runs the removed frame's unwind handler before committing TEB.ExceptionList");

        // ExceptionContinueExecution is not a legal unwind callback result.
        ok &= expect(
            memory.write32(
                teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                firstFrame) &&
                installHandlerCode(
                    continueExecutionCdecl.data(),
                    continueExecutionCdecl.size()),
            "restores the chain and installs an unsupported unwind disposition");
        const auto rejectedUnwindPlan =
            wincompat::runtime::prepareGuestSehUnwind32(
                memory, teb, secondFrame);
        const auto rejectedUnwind =
            wincompat::runtime::executeGuestSehUnwindHandlers32(
                memory, handlerStack, rejectedUnwindPlan, packet,
                handlerRegions, wincompat::cpu::CpuState32{},
                apiDispatcher, 100U);
        ok &= expect(
            rejectedUnwind.status ==
                wincompat::runtime::GuestSehUnwindExecutionStatus32::
                    unsupportedDisposition &&
                memory.read32(
                    teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    unwindHead) &&
                unwindHead == firstFrame &&
                handlerStack.stackPointer() == handlerStack.top(),
            "rejects ExceptionContinueExecution during unwind without unlinking frames");

        ok &= expect(
            memory.write32(
                teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                firstFrame) &&
                memory.write32(firstFrame, secondFrame) &&
                memory.write32(firstFrame + 4U, codeBase + 0x20U) &&
                memory.write32(secondFrame, kGuestSehNoExceptionList32) &&
                memory.write32(secondFrame + 4U, codeBase + 0x20U) &&
                installHandlerCode(
                    boundedHandler.data(), boundedHandler.size()),
            "restores a two-frame chain for full exit-unwind execution");
        const auto exitUnwindPlan =
            wincompat::runtime::prepareGuestSehUnwind32(
                memory, teb, kGuestSehNoExceptionList32);
        const auto exitUnwindExecution =
            wincompat::runtime::executeGuestSehUnwindHandlers32(
                memory, handlerStack, exitUnwindPlan, packet,
                handlerRegions, wincompat::cpu::CpuState32{},
                apiDispatcher, 100U);
        std::uint32_t exitUnwindFlags = 0U;
        ok &= expect(
            exitUnwindExecution.succeeded() &&
                exitUnwindExecution.handlersInvoked == 2U &&
                memory.read32(recordAddress + 4U, exitUnwindFlags) &&
                (exitUnwindFlags &
                    wincompat::runtime::kGuestExceptionUnwindingFlag32) != 0U &&
                (exitUnwindFlags &
                    wincompat::runtime::kGuestExceptionExitUnwindFlag32) != 0U &&
                memory.read32(
                    teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                    unwindHead) &&
                unwindHead == kGuestSehNoExceptionList32 &&
                handlerStack.stackPointer() == handlerStack.top(),
            "executes every active frame during exit unwind and sets EXIT_UNWIND");
    }

    std::uint32_t collidedUnwindHead = 0U;
    // A collided unwind redirects the cursor to a frame already covered
    // by a nested unwind. The callback for the skipped frame must not run twice.
    const std::array<std::uint8_t, 19U> collidedUnwindHandler{
        0x8BU, 0x44U, 0x24U, 0x10U,             // mov eax, [esp+16] (dispatcher slot)
        0xBBU, 0x00U, 0xF1U, 0x00U, 0x70U,     // mov ebx, secondFrame
        0x89U, 0x18U,                            // mov [eax], ebx
        0xB8U, 0x03U, 0x00U, 0x00U, 0x00U,     // mov eax, ExceptionCollidedUnwind
        0xC2U, 0x10U, 0x00U                     // ret 16
    };
    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            firstFrame) &&
            memory.write32(firstFrame, secondFrame) &&
            memory.write32(firstFrame + 4U, codeBase + 0x10U) &&
            memory.write32(secondFrame, thirdFrame) &&
            memory.write32(secondFrame + 4U, codeBase + 0x10U) &&
            memory.write32(thirdFrame, kGuestSehNoExceptionList32) &&
            memory.write32(thirdFrame + 4U, codeBase + 0x10U) &&
            installHandlerCode(
                collidedUnwindHandler.data(),
                collidedUnwindHandler.size()),
        "prepares a three-frame chain and a collided-unwind callback");
    const auto collidedPlan =
        wincompat::runtime::prepareGuestSehUnwind32(
            memory, teb, thirdFrame);
    const auto collidedExecution =
        wincompat::runtime::executeGuestSehUnwindHandlers32(
            memory, handlerStack, collidedPlan, packet, handlerRegions,
            wincompat::cpu::CpuState32{}, apiDispatcher, 100U);
    ok &= expect(
        collidedExecution.succeeded() &&
            collidedExecution.handlersInvoked == 1U &&
            collidedExecution.collidedUnwindRestarts == 1U &&
            memory.read32(
                teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                collidedUnwindHead) &&
            collidedUnwindHead == thirdFrame &&
            handlerStack.stackPointer() == handlerStack.top(),
        "honors one validated collided-unwind cursor redirect and commits the original bounded target");

    const std::array<std::uint8_t, 19U> invalidCollidedUnwindHandler{
        0x8BU, 0x44U, 0x24U, 0x10U,             // mov eax, [esp+16] (dispatcher slot)
        0xBBU, 0xEFU, 0xBEU, 0xADU, 0xDEU,     // mov ebx, 0xDEADBEEF
        0x89U, 0x18U,                            // mov [eax], ebx
        0xB8U, 0x03U, 0x00U, 0x00U, 0x00U,     // mov eax, ExceptionCollidedUnwind
        0xC2U, 0x10U, 0x00U                     // ret 16
    };
    ok &= expect(
        memory.write32(
            teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
            firstFrame) &&
            installHandlerCode(
                invalidCollidedUnwindHandler.data(),
                invalidCollidedUnwindHandler.size()),
        "restores the original chain and installs an invalid collided dispatcher pointer");
    const auto invalidCollidedPlan =
        wincompat::runtime::prepareGuestSehUnwind32(
            memory, teb, thirdFrame);
    const auto invalidCollidedExecution =
        wincompat::runtime::executeGuestSehUnwindHandlers32(
            memory, handlerStack, invalidCollidedPlan, packet, handlerRegions,
            wincompat::cpu::CpuState32{}, apiDispatcher, 100U);
    ok &= expect(
        invalidCollidedExecution.status ==
                wincompat::runtime::GuestSehUnwindExecutionStatus32::
                    invalidDispatcherState &&
            memory.read32(
                teb + wincompat::runtime::kGuestTeb32ExceptionListOffset,
                collidedUnwindHead) &&
            collidedUnwindHead == firstFrame &&
            handlerStack.stackPointer() == handlerStack.top(),
        "rejects a collided-unwind pointer outside the planned frame range without unlinking registrations");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
