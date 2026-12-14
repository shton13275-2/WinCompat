#pragma once

#include "wincompat/cpu/Memory64.hpp"

#include <cstdint>
#include <span>
#include <string>

namespace wincompat::runtime {

struct GuestTlsVectorResult64 {
    bool valid{false};
    std::uint64_t base{0U};
    std::uint64_t size{0U};
    std::string error;
};

// Builds the current thread's module-indexed TLS pointer array and publishes
// its address through TEB.ThreadLocalStoragePointer (x64 offset 0x58).
// Entries correspond directly to module TLS indices; zero entries are allowed
// for modules without static TLS. The caller retains ownership of the mapping
// and of every TLS block referenced by the vector.
[[nodiscard]] GuestTlsVectorResult64 initializeGuestTlsVector64(
    cpu::Memory64& memory, std::uint64_t tebBase,
    std::uint64_t vectorBase, std::span<const std::uint64_t> moduleTlsBlocks,
    bool storagePreReserved = false);

} // namespace wincompat::runtime
