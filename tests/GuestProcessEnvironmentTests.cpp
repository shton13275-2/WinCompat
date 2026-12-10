#include "wincompat/runtime/GuestProcessEnvironment.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {

using wincompat::cpu::Memory32;
using wincompat::cpu::Stack32;
using wincompat::runtime::GuestProcessEnvironment32;
using wincompat::runtime::GuestProcessEnvironmentOptions32;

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
    Stack32 stack(memory, 0x70000000U, 0x10000U);
    ok &= expect(stack.valid(), "maps a primary guest stack");

    const auto initialRegionCount = memory.regionCount();
    {
        GuestProcessEnvironment32 environment(memory);
        std::uint32_t error = 0U;
        ok &= expect(environment.initialize(
                         0x00400000U, 1234U, 55U, stack, error) &&
                         error == 0U && environment.initialized(),
                     "maps and initializes the x86 PEB and primary TEB");
        ok &= expect(memory.regionCount() == initialRegionCount + 2U,
                     "maps PEB and TEB as two separate guest pages");

        std::uint32_t imageBase = 0U;
        std::uint32_t self = 0U;
        std::uint32_t processId = 0U;
        std::uint32_t threadId = 0U;
        std::uint32_t pebPointer = 0U;
        std::uint32_t stackBase = 0U;
        std::uint32_t stackLimit = 0U;
        ok &= expect(
            memory.read32(
                environment.pebAddress() +
                    wincompat::runtime::kGuestPeb32ImageBaseOffset,
                imageBase) &&
                imageBase == 0x00400000U &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32SelfOffset,
                    self) &&
                self == environment.primaryTebAddress() &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32ClientIdProcessOffset,
                    processId) &&
                processId == 1234U &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32ClientIdThreadOffset,
                    threadId) &&
                threadId == 55U &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32ProcessEnvironmentBlockOffset,
                    pebPointer) &&
                pebPointer == environment.pebAddress() &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32StackBaseOffset,
                    stackBase) &&
                stackBase == stack.top() &&
                memory.read32(
                    environment.primaryTebAddress() +
                        wincompat::runtime::kGuestTeb32StackLimitOffset,
                    stackLimit) &&
                stackLimit == stack.base(),
            "stores image, process, thread, self, PEB and stack pointers");
        ok &= expect(
            environment.initialize(0x00400000U, 1234U, 55U, stack, error),
            "allows idempotent initialization with matching process identity");
        ok &= expect(
            !environment.initialize(0x00500000U, 1234U, 55U, stack, error) &&
                error == 87U,
            "rejects reinitialization with a different image identity");
    }
    ok &= expect(memory.regionCount() == initialRegionCount,
                 "unmaps both environment pages when the owner is destroyed");

    {
        GuestProcessEnvironmentOptions32 collisionOptions{};
        collisionOptions.pebAddress = 0x70000000U;
        GuestProcessEnvironment32 environment(memory, collisionOptions);
        std::uint32_t error = 0U;
        ok &= expect(!environment.initialize(
                         0x00400000U, 1U, 1U, stack, error) &&
                         error == 8U && !environment.initialized() &&
                         memory.regionCount() == initialRegionCount,
                     "rejects a PEB address that overlaps the primary stack");
    }

    {
        GuestProcessEnvironmentOptions32 invalidOptions{};
        invalidOptions.primaryTebAddress += 1U;
        GuestProcessEnvironment32 environment(memory, invalidOptions);
        std::uint32_t error = 0U;
        ok &= expect(!environment.initialize(
                         0x00400000U, 1U, 1U, stack, error) &&
                         error == 87U && memory.regionCount() == initialRegionCount,
                     "rejects unaligned environment-block addresses without mapping memory");
    }

    if (!ok) {
        return EXIT_FAILURE;
    }
    std::cout << "All guest process environment tests passed.\n";
    return EXIT_SUCCESS;
}
