#include "wincompat/runtime/GuestProcessEnvironment.hpp"
#include "wincompat/runtime/GuestSeh.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>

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

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
