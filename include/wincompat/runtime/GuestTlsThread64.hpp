#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/pe/PEImage.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wincompat::runtime {

struct GuestTlsModuleLayout64 {
    std::string baseName;
    std::uint64_t imageBase{0U};
    bool hasTlsDirectory{false};
    pe::TlsDirectory64 tlsDirectory{};
};

struct GuestTlsCallback64 {
    std::string moduleName;
    std::uint64_t imageBase{0U};
    std::uint64_t address{0U};
};

struct GuestTlsThreadResult64 {
    bool valid{false};
    std::uint64_t vectorBase{0U};
    std::uint64_t vectorSize{0U};
    std::vector<std::uint64_t> blockBases;
    std::vector<GuestTlsCallback64> callbacks;
    std::string error;
};

// Initializes static TLS for one guest thread. modules must already be in
// dependency-first order. blockBases contains one reserved address per module
// with a TLS directory, in that same order. TLS indices are assigned densely
// in TLS-bearing module order. The function publishes the TEB vector only
// after every block and callback target has been validated.
[[nodiscard]] GuestTlsThreadResult64 initializeGuestTlsForThread64(
    cpu::Memory64& memory, std::uint64_t tebBase, std::uint64_t vectorBase,
    std::span<const GuestTlsModuleLayout64> modules,
    std::span<const std::uint64_t> blockBases,
    bool storagePreReserved = false);

} // namespace wincompat::runtime
