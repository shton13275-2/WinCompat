#include "wincompat/runtime/ImportBinder64.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace wincompat::runtime {
namespace {

constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
constexpr std::uint32_t kSectionMemRead = 0x40000000U;
constexpr std::uint32_t kSectionMemWrite = 0x80000000U;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;

struct ProtectionRegion64 {
    std::uint64_t base{0U};
    std::uint64_t size{0U};
    cpu::MemoryPermissions64 original{};
};

struct PendingWrite64 {
    std::uint64_t address{0U};
    std::uint64_t value{0U};
    std::uint64_t previousValue{0U};
};

[[nodiscard]] ImportBindResult64 failure(const char* message) {
    ImportBindResult64 result{};
    result.error = message;
    return result;
}

[[nodiscard]] cpu::MemoryPermissions64 sectionPermissions64(
    std::uint32_t characteristics) {
    return cpu::MemoryPermissions64{
        (characteristics & kSectionMemRead) != 0U,
        (characteristics & kSectionMemWrite) != 0U,
        (characteristics & kSectionMemExecute) != 0U
    };
}

[[nodiscard]] bool containsRange64(
    std::uint64_t regionBase,
    std::uint64_t regionSize,
    std::uint64_t address,
    std::uint64_t length) {
    if (regionSize > std::numeric_limits<std::uint64_t>::max() - regionBase) {
        return false;
    }
    const auto end = regionBase + regionSize;
    return address >= regionBase && address <= end && length <= end - address;
}

} // namespace

ImportBindResult64 bindPE32PlusImports(
    std::span<const std::uint8_t> file,
    const pe::LoadedImage64& loadedImage,
    const ApiRegistry& registry,
    cpu::Memory64& memory) {
    if (!loadedImage.valid) {
        return failure("Cannot bind imports for an invalid PE32+ image");
    }

    const auto metadata = pe::loadMetadata(file);
    if (!metadata.valid) {
        return failure(metadata.error.c_str());
    }
    if (metadata.image.architecture != pe::Architecture::x64) {
        return failure("PE32+ import binding requires an x64 image");
    }
    if (loadedImage.imageBase == 0U ||
        loadedImage.imageBase > kMaximumUserAddress ||
        static_cast<std::uint64_t>(metadata.image.sizeOfImage) >
            (kMaximumUserAddress + 1U) - loadedImage.imageBase) {
        return failure("Loaded PE32+ image range is outside user address space");
    }

    const auto imageEnd =
        loadedImage.imageBase + metadata.image.sizeOfImage;
    const auto imports = pe::loadImports(file, metadata.image);
    if (!imports.valid) {
        return failure(imports.error.c_str());
    }
    if (imports.modules.empty()) {
        ImportBindResult64 result{};
        result.valid = true;
        return result;
    }

    std::vector<ProtectionRegion64> regions;
    std::vector<PendingWrite64> writes;
    std::unordered_set<std::uint64_t> usedIatSlots;
    std::vector<UnresolvedImport64> unresolved;

    const auto addRegion = [&regions](ProtectionRegion64 region) {
        const auto found = std::find_if(
            regions.begin(), regions.end(),
            [&region](const ProtectionRegion64& existing) {
                return existing.base == region.base &&
                       existing.size == region.size;
            });
        if (found == regions.end()) {
            regions.push_back(region);
        }
    };

    for (const auto& module : imports.modules) {
        if (module.symbols.empty()) {
            continue;
        }

        const auto byteCount =
            static_cast<std::uint64_t>(module.symbols.size()) * 8U;
        const auto iatEnd =
            static_cast<std::uint64_t>(module.addressTableRva) + byteCount;
        if (module.addressTableRva == 0U ||
            iatEnd > metadata.image.sizeOfImage) {
            return failure("PE32+ import address table exceeds SizeOfImage");
        }

        const auto absoluteIat =
            loadedImage.imageBase + module.addressTableRva;
        if (absoluteIat > imageEnd || byteCount > imageEnd - absoluteIat) {
            return failure("PE32+ import address table exceeds the mapped image");
        }

        bool regionFound = false;
        if (module.addressTableRva < metadata.image.sizeOfHeaders &&
            iatEnd <= metadata.image.sizeOfHeaders) {
            addRegion(ProtectionRegion64{
                loadedImage.imageBase,
                metadata.image.sizeOfHeaders,
                cpu::MemoryPermissions64{true, false, false}
            });
            regionFound = true;
        } else {
            for (const auto& section : loadedImage.sections) {
                if (!containsRange64(section.base, section.mappedSize,
                                     absoluteIat, byteCount)) {
                    continue;
                }
                addRegion(ProtectionRegion64{
                    section.base,
                    section.mappedSize,
                    sectionPermissions64(section.characteristics)
                });
                regionFound = true;
                break;
            }
        }
        if (!regionFound) {
            return failure("PE32+ IAT is outside mapped image regions");
        }

        for (std::size_t index = 0U; index < module.symbols.size(); ++index) {
            const auto slotAddress =
                absoluteIat + static_cast<std::uint64_t>(index) * 8U;
            if (!usedIatSlots.insert(slotAddress).second) {
                return failure("PE32+ import descriptors contain overlapping IAT slots");
            }

            const auto resolution =
                registry.resolve(module.name, module.symbols[index]);
            if (resolution.status != ApiLookupStatus::found) {
                unresolved.push_back(UnresolvedImport64{
                    module.name, module.symbols[index], resolution.status
                });
                continue;
            }
            if (resolution.guestAddress == 0U ||
                resolution.guestAddress > kMaximumUserAddress ||
                (resolution.executable
                    ? !memory.canExecute(resolution.guestAddress, 1U)
                    : !memory.canRead(resolution.guestAddress, 1U))) {
                return failure("Registered PE32+ import address does not have the required guest memory permissions");
            }
            writes.push_back(PendingWrite64{
                slotAddress, resolution.guestAddress, 0U
            });
        }
    }

    if (!unresolved.empty()) {
        ImportBindResult64 result{};
        result.unresolved = std::move(unresolved);
        result.error = "One or more PE32+ imported APIs are not registered";
        return result;
    }
    if (writes.empty()) {
        ImportBindResult64 result{};
        result.valid = true;
        return result;
    }

    const cpu::MemoryPermissions64 temporaryPermissions{true, true, false};
    std::size_t protectedCount = 0U;
    for (const auto& region : regions) {
        if (!memory.protect(region.base, region.size, temporaryPermissions)) {
            for (std::size_t index = 0U; index < protectedCount; ++index) {
                static_cast<void>(memory.protect(
                    regions[index].base, regions[index].size,
                    regions[index].original));
            }
            return failure("Could not temporarily enable PE32+ IAT write access");
        }
        ++protectedCount;
    }

    for (auto& write : writes) {
        if (!memory.read64(write.address, write.previousValue)) {
            for (const auto& region : regions) {
                static_cast<void>(memory.protect(
                    region.base, region.size, region.original));
            }
            return failure("Could not snapshot the existing PE32+ IAT contents");
        }
    }

    std::size_t writtenCount = 0U;
    for (const auto& write : writes) {
        if (!memory.write64(write.address, write.value)) {
            for (std::size_t index = 0U; index < writtenCount; ++index) {
                static_cast<void>(memory.write64(
                    writes[index].address, writes[index].previousValue));
            }
            for (const auto& region : regions) {
                static_cast<void>(memory.protect(
                    region.base, region.size, region.original));
            }
            return failure("Could not write a resolved address into the PE32+ IAT");
        }
        ++writtenCount;
    }

    bool permissionsRestored = true;
    for (const auto& region : regions) {
        if (!memory.protect(region.base, region.size, region.original)) {
            permissionsRestored = false;
            break;
        }
    }

    if (!permissionsRestored) {
        for (const auto& region : regions) {
            static_cast<void>(memory.protect(
                region.base, region.size, temporaryPermissions));
        }
        for (const auto& write : writes) {
            static_cast<void>(memory.write64(
                write.address, write.previousValue));
        }
        for (const auto& region : regions) {
            static_cast<void>(memory.protect(
                region.base, region.size, region.original));
        }
        return failure("Could not restore final PE32+ image memory permissions");
    }

    ImportBindResult64 result{};
    result.valid = true;
    result.boundCount = writes.size();
    return result;
}

} // namespace wincompat::runtime
