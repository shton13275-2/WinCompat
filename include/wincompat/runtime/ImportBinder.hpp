#pragma once

#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/pe/PELoader.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wincompat::runtime {

struct UnresolvedImport {
    std::string module;
    pe::ImportedSymbol symbol;
    ApiLookupStatus reason{ApiLookupStatus::symbolNotRegistered};
};

struct ImportBindResult {
    bool valid{false};
    std::size_t boundCount{0};
    std::vector<UnresolvedImport> unresolved;
    std::string error;
};

// Resolves imports for a mapped PE32 image and writes guest thunk addresses to
// its IAT. Every registered address must point to executable guest memory.
// Missing APIs are reported together and cause no IAT changes.
[[nodiscard]] ImportBindResult bindPE32Imports(
    std::span<const std::uint8_t> file,
    const pe::LoadedImage32& loadedImage,
    const ApiRegistry& registry,
    cpu::Memory32& memory);

} // namespace wincompat::runtime
