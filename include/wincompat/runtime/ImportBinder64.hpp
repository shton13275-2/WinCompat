#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/pe/PELoader64.hpp"
#include "wincompat/runtime/ApiRegistry.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wincompat::runtime {

struct UnresolvedImport64 {
    std::string module;
    pe::ImportedSymbol symbol;
    ApiLookupStatus reason{ApiLookupStatus::symbolNotRegistered};
};

struct ImportBindResult64 {
    bool valid{false};
    std::size_t boundCount{0U};
    std::vector<UnresolvedImport64> unresolved;
    std::string error;
};

// Resolves PE32+ imports and writes 64-bit guest thunk addresses to the IAT.
// Missing APIs are collected before any IAT modification. Resolved addresses
// must be executable mappings in the 64-bit guest address space.
[[nodiscard]] ImportBindResult64 bindPE32PlusImports(
    std::span<const std::uint8_t> file,
    const pe::LoadedImage64& loadedImage,
    const ApiRegistry& registry,
    cpu::Memory64& memory);

} // namespace wincompat::runtime
