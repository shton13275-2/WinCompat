#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/cpu/X86Interpreter.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace wincompat::runtime {

inline constexpr std::uint32_t kGuestSehNoExceptionList32 = 0xFFFFFFFFU;
inline constexpr std::size_t kGuestSehMaximumFrames32 = 64U;

inline constexpr std::uint32_t kGuestExceptionAccessViolation32 = 0xC0000005U;
inline constexpr std::uint32_t kGuestContextI386ControlInteger32 = 0x00010003U;
inline constexpr std::size_t kGuestExceptionRecord32Size = 80U;
inline constexpr std::size_t kGuestContext32Size = 716U;

struct GuestExceptionPacket32 {
    std::uint32_t exceptionRecordAddress{0U};
    std::uint32_t contextAddress{0U};
    std::uint32_t exceptionCode{kGuestExceptionAccessViolation32};
    std::uint32_t exceptionAddress{0U};
    std::uint32_t accessType{0U};
    std::uint32_t faultAddress{0U};
};


struct GuestSehRegistrationRecord32 {
    std::uint32_t frameAddress{0U};
    std::uint32_t next{ kGuestSehNoExceptionList32 };
    std::uint32_t handler{0U};
};

enum class GuestSehChainStatus32 {
    success,
    invalidTeb,
    invalidStackBounds,
    invalidLimit,
    invalidFrame,
    unreadableFrame,
    invalidHandler,
    cycleDetected,
    frameLimitExceeded
};

struct GuestSehChainResult32 {
    GuestSehChainStatus32 status{GuestSehChainStatus32::success};
    std::uint32_t stackBase{0U};
    std::uint32_t stackLimit{0U};
    std::array<GuestSehRegistrationRecord32, kGuestSehMaximumFrames32> frames{};
    std::size_t frameCount{0U};
    std::string error;

    [[nodiscard]] bool valid() const noexcept {
        return status == GuestSehChainStatus32::success;
    }
};

// Reads the active x86 thread's FS:[0] registration chain from its TEB.
// Every record must be aligned, fully contained in the TEB-reported stack,
// and point to executable guest code. Traversal is bounded and cycle-checked.
// This only validates the chain; it does not invoke exception handlers.
[[nodiscard]] GuestSehChainResult32 inspectGuestSehChain32(
    const cpu::Memory32& memory,
    std::uint32_t tebAddress,
    std::size_t maximumFrames = kGuestSehMaximumFrames32);

// Serializes an x86 EXCEPTION_RECORD and CONTEXT into caller-reserved
// writable guest memory. AccessViolation parameters are: 0=read, 1=write,
// 8=execute, followed by the faulting guest address. No handler is invoked.
[[nodiscard]] bool buildGuestAccessViolationPacket32(
    const cpu::ExecutionResult& execution,
    cpu::Memory32& memory,
    std::uint32_t exceptionRecordAddress,
    std::uint32_t contextAddress,
    GuestExceptionPacket32& packet,
    std::string& error);

} // namespace wincompat::runtime
