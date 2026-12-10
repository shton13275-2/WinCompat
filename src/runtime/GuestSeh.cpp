#include "wincompat/runtime/GuestSeh.hpp"

#include "wincompat/runtime/GuestProcessEnvironment.hpp"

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

} // namespace wincompat::runtime
