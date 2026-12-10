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
        recordEnd > std::numeric_limits<std::uint32_t>::max() ||
        contextEnd > std::numeric_limits<std::uint32_t>::max() ||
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

    // Win32 x86 CONTEXT layout. Fields not represented by CpuState32,
    // including floating-point, debug, and extended registers, are zeroed.
    constexpr std::size_t kContextFlagsOffset = 0U;
    constexpr std::size_t kSegGsOffset = 140U;
    constexpr std::size_t kSegFsOffset = 144U;
    constexpr std::size_t kSegEsOffset = 148U;
    constexpr std::size_t kSegDsOffset = 152U;
    constexpr std::size_t kEdiOffset = 156U;
    constexpr std::size_t kEsiOffset = 160U;
    constexpr std::size_t kEbxOffset = 164U;
    constexpr std::size_t kEdxOffset = 168U;
    constexpr std::size_t kEcxOffset = 172U;
    constexpr std::size_t kEaxOffset = 176U;
    constexpr std::size_t kEbpOffset = 180U;
    constexpr std::size_t kEipOffset = 184U;
    constexpr std::size_t kSegCsOffset = 188U;
    constexpr std::size_t kEFlagsOffset = 192U;
    constexpr std::size_t kEspOffset = 196U;
    constexpr std::size_t kSegSsOffset = 200U;

    std::array<std::uint8_t, kGuestContext32Size> context{};
    writeLittleEndian32(
        context, kContextFlagsOffset, kGuestContextI386Full32);
    writeLittleEndian32(context, kSegGsOffset, 0U);
    writeLittleEndian32(context, kSegFsOffset, 0U);
    writeLittleEndian32(context, kSegEsOffset, 0U);
    writeLittleEndian32(context, kSegDsOffset, 0U);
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
    writeLittleEndian32(context, kSegCsOffset, 0U);
    writeLittleEndian32(context, kEFlagsOffset, execution.state.eflags);
    writeLittleEndian32(
        context, kEspOffset,
        execution.state.registers[
            static_cast<std::size_t>(cpu::Register32::esp)]);
    writeLittleEndian32(context, kSegSsOffset, 0U);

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

} // namespace wincompat::runtime
