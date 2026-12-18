#include "wincompat/cpu/Memory64.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main() {
    using namespace wincompat::cpu;
    bool ok = true;
    Memory64 memory(0x5000U);

    constexpr std::uint64_t highBase = 0x0000001200001000ULL;
    std::uint64_t allocatedBase = 0U;
    ok &= expect(memory.mapFirstAvailable(
                     0x1000U, 0x1000U, highBase, highBase + 0x5000U,
                     MemoryPermissions64{true, true, false}, allocatedBase) &&
                     allocatedBase == highBase,
                 "finds and atomically maps the first aligned free range");
    ok &= expect(memory.mapFirstAvailable(
                     0x1000U, 0x1000U, highBase, highBase + 0x5000U,
                     MemoryPermissions64{}, allocatedBase) &&
                     allocatedBase == highBase + 0x1000U,
                 "skips previously allocated guest ranges");
    ok &= expect(memory.unmap(highBase, 0x1000U) &&
                     memory.unmap(highBase + 0x1000U, 0x1000U),
                 "releases ranges allocated by the first-fit mapper");
    ok &= expect(!memory.mapFirstAvailable(
                     0x1000U, 3U, highBase, highBase + 0x5000U,
                     MemoryPermissions64{}, allocatedBase),
                 "rejects non-power-of-two allocation alignment");
    ok &= expect(memory.map(highBase, 16U),
                 "maps guest memory above the 4-GiB boundary");
    ok &= expect(memory.mappedBytes() == 16U && memory.regionCount() == 1U,
                 "tracks mapped bytes and regions");
    ok &= expect(memory.write64(highBase, 0xFEDCBA9876543210ULL),
                 "writes a 64-bit little-endian value");
    std::uint64_t value = 0U;
    ok &= expect(memory.read64(highBase, value) &&
                     value == 0xFEDCBA9876543210ULL,
                 "reads a 64-bit little-endian value");
    ok &= expect(!memory.map(highBase + 8U, 8U),
                 "rejects overlapping mappings");
    ok &= expect(!memory.map(0x0000001300000000ULL, 0x5000U),
                 "enforces the configured host backing-store budget");
    ok &= expect(!memory.map(UINT64_MAX - 3U, 8U),
                 "rejects guest ranges that overflow the 64-bit address space");

    ok &= expect(memory.protect(highBase, 16U,
                                MemoryPermissions64{true, false, false}),
                 "can make a whole region read-only");
    ok &= expect(memory.canRead(highBase, 8U) &&
                     !memory.canWrite(highBase, 8U) &&
                     !memory.canExecute(highBase),
                 "enforces read-only, non-executable permissions");
    ok &= expect(!memory.write64(highBase, 1U),
                 "rejects writes to a read-only region");
    ok &= expect(memory.protect(highBase, 16U,
                                MemoryPermissions64{true, true, true}) &&
                     memory.canExecute(highBase, 16U),
                 "can enable execution permission explicitly");
    ok &= expect(memory.unmap(highBase, 16U) &&
                     memory.mappedBytes() == 0U && memory.regionCount() == 0U,
                 "unmaps the region and releases its accounting");
    ok &= expect(!memory.canRead(highBase),
                 "rejects reads after unmapping");
    {
        Memory64 ordered(0x300U);
        constexpr std::uint64_t low = 0x0000001200000000ULL;
        constexpr std::uint64_t middle = low + 0x1000U;
        constexpr std::uint64_t high = low + 0x2000U;
        ok &= expect(ordered.map(high, 0x100U) &&
                         ordered.map(low, 0x100U) &&
                         ordered.map(middle, 0x100U),
                     "accepts mappings inserted in non-address order");
        ok &= expect(ordered.write64(low, 0x1111222233334444ULL) &&
                         ordered.write64(middle, 0x5555666677778888ULL) &&
                         ordered.write64(high, 0x9999AAAABBBBCCCCULL),
                     "finds sorted guest regions after out-of-order insertion");
        std::uint64_t lowValue = 0U;
        std::uint64_t middleValue = 0U;
        std::uint64_t highValue = 0U;
        ok &= expect(ordered.read64(low, lowValue) &&
                         ordered.read64(middle, middleValue) &&
                         ordered.read64(high, highValue) &&
                         lowValue == 0x1111222233334444ULL &&
                         middleValue == 0x5555666677778888ULL &&
                         highValue == 0x9999AAAABBBBCCCCULL,
                     "reads from each sorted guest region correctly");
        ok &= expect(!ordered.map(middle - 8U, 16U) &&
                         ordered.unmap(middle, 0x100U) &&
                         !ordered.canRead(middle),
                     "preserves overlap rejection and lookup after unmapping");
        ok &= expect(ordered.canRead(low) && ordered.canRead(high),
                     "keeps neighboring mappings accessible after unmapping");
    }
    {
        Memory64 gaps(0x1000U); constexpr std::uint64_t base=0x0000001200002000ULL;
        ok &= expect(gaps.map(base,0x1000U), "maps query test region");
        MemoryRegionInfo64 info{}; bool mapped=true;
        ok &= expect(gaps.queryAddressSpace(base-0x1000U,info,mapped) && !mapped && info.base==0U && info.size==base, "queries large free gap before mapped region");
        ok &= expect(gaps.queryAddressSpace(base+0x1000U,info,mapped) && !mapped && info.base==base+0x1000U && info.size==UINT64_MAX-(base+0x1000U), "queries free gap after mapped region");
        ok &= expect(gaps.queryAddressSpace(base+8U,info,mapped) && mapped && info.base==base && info.size==0x1000U, "queries mapped x64 region");
    }
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
