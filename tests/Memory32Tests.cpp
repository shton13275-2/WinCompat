#include "wincompat/cpu/Memory32.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {

using wincompat::cpu::Memory32;
using wincompat::cpu::MemoryPermissions;
using wincompat::cpu::Stack32;

bool expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
    }
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    {
        Memory32 memory(64U);
        ok &= expect(memory.map(0x1000U, 16U), "maps a guest region");
        ok &= expect(memory.mappedBytes() == 16U,
                     "tracks mapped memory capacity");
        ok &= expect(memory.regionCount() == 1U,
                     "tracks mapped region count");

        ok &= expect(memory.write8(0x1000U, 0x5AU),
                     "writes one byte into mapped memory");
        std::uint8_t byte = 0;
        ok &= expect(memory.read8(0x1000U, byte) && byte == 0x5AU,
                     "reads one byte from mapped memory");

        ok &= expect(memory.write32(0x1004U, 0x12345678U),
                     "writes a 32-bit little-endian value");
        std::uint32_t word = 0;
        ok &= expect(memory.read32(0x1004U, word) &&
                         word == 0x12345678U,
                     "reads a 32-bit little-endian value");

        ok &= expect(!memory.read8(0x2000U, byte),
                     "rejects reads from unmapped memory");
        ok &= expect(!memory.write32(0x100EU, 0xAABBCCDDU),
                     "rejects an access crossing a region boundary");
        ok &= expect(!memory.map(0x1008U, 8U),
                     "rejects overlapping mappings");
        ok &= expect(!memory.map(0x3000U, 0U),
                     "rejects zero-sized mappings");
    }

    {
        Memory32 memory(8U);
        ok &= expect(memory.map(0x4000U, 8U),
                     "maps a region within the memory budget");
        ok &= expect(!memory.map(0x5000U, 1U),
                     "enforces the configured memory budget");
        ok &= expect(memory.mappedBytes() == 8U,
                     "keeps accounting unchanged after failed mapping");
    }

    {
        Memory32 memory(64U);
        ok &= expect(!memory.map(0xFFFFFFF0U, 32U),
                     "rejects a mapping that wraps the 32-bit address space");
        ok &= expect(memory.mappedBytes() == 0U,
                     "does not account a rejected overflowing mapping");
    }

    {
        Memory32 memory(16U);
        ok &= expect(memory.map(0x6000U, 8U,
                                MemoryPermissions{true, false}),
                     "maps a read-only region");
        std::uint8_t byte = 0;
        ok &= expect(memory.read8(0x6000U, byte),
                     "allows reads from a read-only region");
        ok &= expect(!memory.write8(0x6000U, 0xFFU),
                     "denies writes to a read-only region");
        ok &= expect(memory.map(0x7000U, 8U,
                                MemoryPermissions{false, false, false}),
                     "maps a reserved but inaccessible region");
        ok &= expect(!memory.read8(0x7000U, byte) &&
                         !memory.write8(0x7000U, 0xFFU) &&
                         !memory.canExecute(0x7000U),
                     "denies all access to an inaccessible reservation");
        ok &= expect(memory.unmap(0x7000U, 8U),
                     "releases an inaccessible reservation");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x8000U, 16U);
        ok &= expect(stack.valid(), "creates a valid guest stack");
        ok &= expect(stack.stackPointer() == 0x8010U,
                     "initializes ESP to the top of the stack");

        ok &= expect(stack.push32(0x11111111U),
                     "pushes the first stack value");
        ok &= expect(stack.push32(0x22222222U),
                     "pushes the second stack value");
        ok &= expect(stack.stackPointer() == 0x8008U,
                     "moves ESP downward on push");

        std::uint32_t value = 0;
        ok &= expect(stack.pop32(value) && value == 0x22222222U,
                     "pops stack values in LIFO order");
        ok &= expect(stack.pop32(value) && value == 0x11111111U,
                     "pops the remaining stack value");
        ok &= expect(stack.stackPointer() == 0x8010U,
                     "restores ESP after matching pushes and pops");
        ok &= expect(!stack.pop32(value),
                     "rejects stack underflow");
    }

    {
        Memory32 memory(64U);
        Stack32 stack(memory, 0x9000U, 8U);
        ok &= expect(stack.valid(), "creates a small stack");
        ok &= expect(stack.push32(1U), "fills first stack slot");
        ok &= expect(stack.push32(2U), "fills second stack slot");
        const auto pointerBeforeFailure = stack.stackPointer();
        ok &= expect(!stack.push32(3U), "rejects stack overflow");
        ok &= expect(stack.stackPointer() == pointerBeforeFailure,
                     "does not change ESP after failed push");
    }

    {
        Memory32 memory(64U);
        Stack32 tooSmall(memory, 0xA000U, 3U);
        ok &= expect(!tooSmall.valid(),
                     "rejects a stack smaller than one 32-bit word");

        Stack32 overflowing(memory, 0xFFFFFFF0U, 32U);
        ok &= expect(!overflowing.valid(),
                     "rejects a stack whose top cannot fit in ESP");
    }

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
