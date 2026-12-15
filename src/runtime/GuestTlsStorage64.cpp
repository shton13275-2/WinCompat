#include "wincompat/runtime/GuestTlsStorage64.hpp"

#include <limits>
#include <utility>

namespace wincompat::runtime {

GuestTlsStorageAllocation64 allocateGuestTlsStorage64(
    cpu::Memory64& memory,
    const std::vector<GuestTlsModuleLayout64>& modules,
    std::uint64_t minimumAddress,
    std::uint64_t maximumAddressExclusive) {
    GuestTlsStorageAllocation64 result{};
    std::size_t tlsCount = 0U;
    for (const auto& module : modules) {
        if (module.hasTlsDirectory) ++tlsCount;
    }
    if (tlsCount == 0U) {
        result.valid = true;
        return result;
    }
    if (tlsCount > std::numeric_limits<std::uint64_t>::max() /
                       sizeof(std::uint64_t)) {
        result.error = "The TLS vector size overflows";
        return result;
    }

    struct Mapping { std::uint64_t base; std::uint64_t size; };
    std::vector<Mapping> mappings;
    try {
        mappings.reserve(tlsCount + 1U);
        result.blockBases.reserve(tlsCount);
    } catch (...) {
        result.error = "Could not allocate TLS reservation metadata";
        return result;
    }
    const auto rollback = [&memory, &mappings]() {
        for (auto it = mappings.rbegin(); it != mappings.rend(); ++it) {
            static_cast<void>(memory.unmap(it->base, it->size));
        }
    };

    for (const auto& module : modules) {
        if (!module.hasTlsDirectory) continue;
        const auto raw = static_cast<std::uint64_t>(
            module.tlsDirectory.rawDataSize);
        const auto zero = static_cast<std::uint64_t>(
            module.tlsDirectory.zeroFillSize);
        if (raw > std::numeric_limits<std::uint64_t>::max() - zero) {
            rollback();
            result.error = "A module TLS block size overflows";
            return result;
        }
        const auto size = raw + zero == 0U ? 1U : raw + zero;
        std::uint64_t base = 0U;
        if (!memory.mapFirstAvailable(
                size, 16U, minimumAddress, maximumAddressExclusive,
                cpu::MemoryPermissions64{true, true, false}, base)) {
            rollback();
            result.blockBases.clear();
            result.error = "Could not reserve a guest static TLS block";
            return result;
        }
        try {
            mappings.push_back({base, size});
            result.blockBases.push_back(base);
        } catch (...) {
            static_cast<void>(memory.unmap(base, size));
            rollback();
            result.blockBases.clear();
            result.error = "Could not record a guest TLS block reservation";
            return result;
        }
    }

    const auto vectorSize = static_cast<std::uint64_t>(tlsCount) *
        sizeof(std::uint64_t);
    if (!memory.mapFirstAvailable(
            vectorSize, 8U, minimumAddress, maximumAddressExclusive,
            cpu::MemoryPermissions64{true, true, false}, result.vectorBase)) {
        rollback();
        result.blockBases.clear();
        result.vectorBase = 0U;
        result.error = "Could not reserve the guest TLS vector";
        return result;
    }
    try {
        mappings.push_back({result.vectorBase, vectorSize});
    } catch (...) {
        static_cast<void>(memory.unmap(result.vectorBase, vectorSize));
        rollback();
        result.blockBases.clear();
        result.vectorBase = 0U;
        result.error = "Could not record the guest TLS vector reservation";
        return result;
    }

    result.valid = true;
    return result;
}

} // namespace wincompat::runtime
