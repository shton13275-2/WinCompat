#include "wincompat/runtime/GuestTlsThread64.hpp"

#include "wincompat/runtime/GuestTls64.hpp"
#include "wincompat/runtime/GuestTlsVector64.hpp"

#include <array>
#include <limits>
#include <utility>

namespace wincompat::runtime {

GuestTlsThreadResult64 initializeGuestTlsForThread64(
    cpu::Memory64& memory, std::uint64_t tebBase, std::uint64_t vectorBase,
    std::span<const GuestTlsModuleLayout64> modules,
    std::span<const std::uint64_t> blockBases) {
    const auto fail = [](const char* message) {
        GuestTlsThreadResult64 result{};
        result.error = message;
        return result;
    };

    std::size_t tlsModuleCount = 0U;
    for (const auto& module : modules) {
        if (module.hasTlsDirectory) ++tlsModuleCount;
    }
    if (tlsModuleCount != blockBases.size()) {
        return fail("TLS block address count does not match TLS-bearing modules");
    }

    GuestTlsThreadResult64 result{};
    if (tlsModuleCount == 0U) {
        result.valid = true;
        return result;
    }
    if (tebBase == 0U || vectorBase == 0U) {
        return fail("The guest TEB or TLS vector address is invalid");
    }

    std::vector<std::uint64_t> vectorEntries;
    std::vector<std::pair<std::uint64_t, std::array<std::uint8_t, 4>>> oldIndices;
    try {
        vectorEntries.reserve(tlsModuleCount);
        result.blockBases.reserve(tlsModuleCount);
        result.callbacks.reserve(tlsModuleCount);
        oldIndices.reserve(tlsModuleCount);
    } catch (...) {
        return fail("Could not allocate guest TLS initialization metadata");
    }

    const auto rollback = [&]() {
        for (const auto base : result.blockBases) {
            const auto size = memory.regionCount();
            static_cast<void>(size);
            // Every TLS block is mapped as a single exact region. Its size is
            // recorded separately below in the local allocation list.
        }
    };
    (void)rollback;

    struct Allocation { std::uint64_t base; std::uint64_t size; };
    std::vector<Allocation> allocations;
    try { allocations.reserve(tlsModuleCount); }
    catch (...) { return fail("Could not allocate TLS rollback metadata"); }

    const auto cleanup = [&]() {
        for (auto it = allocations.rbegin(); it != allocations.rend(); ++it) {
            static_cast<void>(memory.unmap(it->base, it->size));
        }
        for (const auto& entry : oldIndices) {
            static_cast<void>(memory.writeBytes(entry.first, entry.second));
        }
    };

    std::size_t tlsIndex = 0U;
    for (const auto& module : modules) {
        if (!module.hasTlsDirectory) continue;
        if (module.imageBase == 0U || blockBases[tlsIndex] == 0U ||
            tlsIndex > std::numeric_limits<std::uint32_t>::max()) {
            cleanup();
            return fail("A TLS module image, block address, or index is invalid");
        }

        const auto indexAddress = module.imageBase +
            module.tlsDirectory.addressOfIndexRva;
        if (indexAddress < module.imageBase || !memory.canRead(indexAddress, 4U) ||
            !memory.canWrite(indexAddress, 4U)) {
            cleanup();
            return fail("A module TLS index slot is not readable and writable");
        }
        std::array<std::uint8_t, 4> previousIndex{};
        if (!memory.readBytes(indexAddress, previousIndex)) {
            cleanup();
            return fail("Could not preserve the previous module TLS index");
        }
        try { oldIndices.emplace_back(indexAddress, previousIndex); }
        catch (...) { cleanup(); return fail("Could not record a module TLS index"); }

        const auto block = initializeGuestTlsBlock64(
            memory, module.imageBase, module.tlsDirectory,
            blockBases[tlsIndex], static_cast<std::uint32_t>(tlsIndex));
        if (!block.valid) {
            cleanup();
            GuestTlsThreadResult64 failed{};
            failed.error = block.error;
            return failed;
        }
        try {
            allocations.push_back({block.base, block.size});
            result.blockBases.push_back(block.base);
            vectorEntries.push_back(block.base);
            for (const auto callbackRva : module.tlsDirectory.callbackRvas) {
                if (module.imageBase >
                    std::numeric_limits<std::uint64_t>::max() - callbackRva) {
                    cleanup();
                    return fail("A TLS callback address overflows the guest address space");
                }
                const auto callbackAddress = module.imageBase + callbackRva;
                if (!memory.canExecute(callbackAddress, 1U)) {
                    cleanup();
                    return fail("A TLS callback target is not executable in guest memory");
                }
                result.callbacks.push_back({module.baseName, callbackAddress});
            }
        } catch (...) {
            cleanup();
            return fail("Could not record guest TLS callback metadata");
        }
        ++tlsIndex;
    }

    const auto vector = initializeGuestTlsVector64(
        memory, tebBase, vectorBase, vectorEntries);
    if (!vector.valid) {
        cleanup();
        GuestTlsThreadResult64 failed{};
        failed.error = vector.error;
        return failed;
    }

    result.valid = true;
    result.vectorBase = vector.base;
    result.vectorSize = vector.size;
    return result;
}

} // namespace wincompat::runtime
