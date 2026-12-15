#pragma once

#include "wincompat/runtime/GuestTlsThread64.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace wincompat::runtime {

struct GuestTlsStorageAllocation64 {
    bool valid{false};
    std::uint64_t vectorBase{0U};
    std::vector<std::uint64_t> blockBases;
    std::string error;
};

// Reserves non-overlapping, zero-filled guest mappings for a thread's static
// TLS blocks and module-indexed TLS vector. All mappings are rolled back if
// any reservation fails. The caller owns successful mappings and must unmap
// them during thread teardown.
[[nodiscard]] GuestTlsStorageAllocation64 allocateGuestTlsStorage64(
    cpu::Memory64& memory,
    const std::vector<GuestTlsModuleLayout64>& modules,
    std::uint64_t minimumAddress = 0x0000000060000000ULL,
    std::uint64_t maximumAddressExclusive = 0x0000800000000000ULL);

} // namespace wincompat::runtime
