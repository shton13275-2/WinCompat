#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/pe/PEImage.hpp"

#include <cstdint>
#include <string>

namespace wincompat::runtime {

struct GuestTlsBlockResult64 {
    bool valid{false};
    std::uint64_t base{0U};
    std::uint64_t size{0U};
    std::string error;
};

// Creates one module's static TLS block at a caller-reserved per-thread
// address. The mapped block is zero-filled before the image template is
// copied; AddressOfIndex receives the caller-assigned module TLS index.
// The caller owns the mapping and must coordinate TEB TLS-vector publication.
[[nodiscard]] GuestTlsBlockResult64 initializeGuestTlsBlock64(
    cpu::Memory64& memory, std::uint64_t imageBase,
    const pe::TlsDirectory64& tls, std::uint64_t blockBase,
    std::uint32_t moduleTlsIndex,
    bool storagePreReserved = false);

} // namespace wincompat::runtime
