#include "wincompat/runtime/GuestProcessEnvironment.hpp"
#include "wincompat/runtime/GuestSeh.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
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
    constexpr std::uint32_t codeBase = 0x00400000U;

    ok &= expect(
        memory.map(teb, 0x1000U, MemoryPermissions{true, true, false}) &&
            memory.map(stackLimit, stackBase - stackLimit,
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
            value == wincompat::runtime::kGuestContextI386ControlInteger32 &&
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
            value == wincompat::runtime::kGuestContextI386Full32 &&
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

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
