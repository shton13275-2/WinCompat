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


    {
        Memory32 memory(64U);
        ok &= expect(memory.map(0xA000U, 16U,
                                MemoryPermissions{true, true, false}),
                     "maps a region for partial protection tests");
        ok &= expect(memory.write32(0xA000U, 0x11223344U) &&
                         memory.write32(0xA004U, 0x55667788U),
                     "writes bytes before changing a subrange protection");
        ok &= expect(memory.protect(
                         0xA004U, 4U,
                         MemoryPermissions{true, false, false}),
                     "changes protection on a subrange of one region");
        std::uint32_t value = 0U;
        ok &= expect(memory.read32(0xA004U, value) &&
                         value == 0x55667788U,
                     "preserves bytes in a newly read-only subrange");
        ok &= expect(!memory.write32(0xA004U, 0U) &&
                         memory.write32(0xA000U, 0xAABBCCDDU) &&
                         memory.write32(0xA008U, 0x01020304U),
                     "enforces the new protection without affecting neighbors");
        MemoryPermissions permissions{};
        ok &= expect(memory.permissionsAt(0xA004U, permissions) &&
                         permissions.readable && !permissions.writable &&
                         !permissions.executable,
                     "reports permissions for an address");
        ok &= expect(!memory.canWrite(0xA000U, 8U),
                     "rejects a write spanning a read-only subrange");
        ok &= expect(memory.protect(
                         0xA000U, 16U,
                         MemoryPermissions{true, true, false}),
                     "restores protection across split regions");
        ok &= expect(memory.canWrite(0xA000U, 16U),
                     "supports writable access across restored split regions");
    }

    {
        Memory32 memory(32U);
        ok &= expect(memory.map(0xB000U, 2U,
                                MemoryPermissions{true, true, false}) &&
                         memory.map(0xB002U, 2U,
                                    MemoryPermissions{true, true, false}),
                     "maps adjacent two-byte regions for a cross-boundary 32-bit access");
        ok &= expect(memory.write32(0xB000U, 0xCAFEBABEU),
                     "writes a word across adjacent regions");
        std::uint32_t value = 0U;
        ok &= expect(memory.read32(0xB000U, value) &&
                         value == 0xCAFEBABEU,
                     "reads a word across adjacent regions");
        ok &= expect(memory.protect(
                         0xB000U, 4U,
                         MemoryPermissions{false, false, false}),
                     "protects a range spanning adjacent regions");
        ok &= expect(!memory.read32(0xB000U, value),
                     "denies reads after protecting the adjacent range");
        ok &= expect(memory.protect(
                         0xB000U, 4U,
                         MemoryPermissions{true, true, false}) &&
                         memory.read32(0xB000U, value) &&
                         value == 0xCAFEBABEU,
                     "restores a range spanning adjacent regions");
        ok &= expect(memory.unmap(0xB000U, 4U) &&
                         memory.mappedBytes() == 0U &&
                         memory.regionCount() == 0U,
                     "unmaps an allocation after protection split its regions");
    }

    {
        Memory32 memory(0x1000U); ok &= expect(memory.map(0x2000U,0x1000U), "maps query test region");
        wincompat::cpu::MemoryRegionInfo32 info{}; bool mapped=true;
        ok &= expect(memory.queryAddressSpace(0x1000U,info,mapped) && !mapped && info.base==0U && info.size==0x2000U, "queries free gap before mapped region");
        ok &= expect(memory.queryAddressSpace(0x2800U,info,mapped) && mapped && info.base==0x2000U && info.size==0x1000U, "queries mapped region");
        ok &= expect(memory.queryAddressSpace(0x4000U,info,mapped) && !mapped && info.base==0x3000U && info.size==0xFFFFD000U, "queries free gap after mapped region");
    }
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
