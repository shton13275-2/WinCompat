#include "wincompat/runtime/ImportBinder.hpp"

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

struct ProtectionRegion {
    std::uint32_t base{0};
    std::uint32_t size{0};
    cpu::MemoryPermissions original{};
};

struct PendingWrite {
    std::uint32_t address{0};
    std::uint32_t value{0};
    std::uint32_t previousValue{0};
};

[[nodiscard]] ImportBindResult failure(const char* message) {
    ImportBindResult result{};
    result.error = message;
    return result;
}

[[nodiscard]] cpu::MemoryPermissions sectionPermissions(
    std::uint32_t characteristics) {
    return cpu::MemoryPermissions{
        (characteristics & kSectionMemRead) != 0U,
        (characteristics & kSectionMemWrite) != 0U,
        (characteristics & kSectionMemExecute) != 0U
    };
}

[[nodiscard]] bool containsRange(std::uint32_t regionBase,
                                 std::uint32_t regionSize,
                                 std::uint64_t address,
                                 std::uint64_t length) {
    const auto begin = static_cast<std::uint64_t>(regionBase);
    const auto end = begin + regionSize;
    return address >= begin && address <= end && length <= end - address;
}

} // namespace

ImportBindResult bindPE32Imports(
    std::span<const std::uint8_t> file,
    const pe::LoadedImage32& loadedImage,
    const ApiRegistry& registry,
    cpu::Memory32& memory) {
    if (!loadedImage.valid) {
        return failure("Cannot bind imports for an invalid loaded image");
    }

    const auto metadata = pe::loadMetadata(file);
    if (!metadata.valid) {
        return failure(metadata.error.c_str());
    }
    if (metadata.image.architecture != pe::Architecture::x86) {
        return failure("Import binding currently supports PE32 x86 only");
    }
    if (metadata.image.imageBase > std::numeric_limits<std::uint32_t>::max()) {
        return failure("PE32 preferred image base exceeds the 32-bit space");
    }
    const auto imageEnd =
        static_cast<std::uint64_t>(loadedImage.imageBase) +
        metadata.image.sizeOfImage;
    if (imageEnd >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::uint32_t>::max()) + 1U ||
        loadedImage.imageBase == 0U) {
        return failure("Loaded PE32 image range is invalid");
    }

    const auto imports = pe::loadImports(file, metadata.image);
    if (!imports.valid) {
        return failure(imports.error.c_str());
    }
    if (imports.modules.empty()) {
        ImportBindResult result{};
        result.valid = true;
        return result;
    }

    std::vector<ProtectionRegion> regions;
    std::vector<PendingWrite> writes;
    std::unordered_set<std::uint32_t> usedIatSlots;
    std::vector<UnresolvedImport> unresolved;

    const auto addRegion = [&regions](ProtectionRegion region) {
        const auto found = std::find_if(
            regions.begin(), regions.end(),
            [&region](const ProtectionRegion& existing) {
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
            static_cast<std::uint64_t>(module.symbols.size()) * 4U;
        const auto iatEnd =
            static_cast<std::uint64_t>(module.addressTableRva) + byteCount;
        if (module.addressTableRva == 0U ||
            iatEnd > metadata.image.sizeOfImage) {
            return failure("Import address table exceeds SizeOfImage");
        }

        const auto absoluteIat =
            static_cast<std::uint64_t>(loadedImage.imageBase) +
            module.addressTableRva;
        if (absoluteIat + byteCount >
                static_cast<std::uint64_t>(
                    std::numeric_limits<std::uint32_t>::max()) + 1U) {
            return failure("Import address table exceeds the guest address space");
        }

        bool regionFound = false;
        if (module.addressTableRva < metadata.image.sizeOfHeaders &&
            iatEnd <= metadata.image.sizeOfHeaders) {
            addRegion(ProtectionRegion{
                loadedImage.imageBase,
                metadata.image.sizeOfHeaders,
                cpu::MemoryPermissions{true, false, false}
            });
            regionFound = true;
        } else {
            for (const auto& section : loadedImage.sections) {
                if (!containsRange(section.base, section.mappedSize,
                                   absoluteIat, byteCount)) {
                    continue;
                }
                addRegion(ProtectionRegion{
                    section.base,
                    section.mappedSize,
                    sectionPermissions(section.characteristics)
                });
                regionFound = true;
                break;
            }
        }
        if (!regionFound) {
            return failure("Import address table is outside mapped image regions");
        }

        for (std::size_t index = 0; index < module.symbols.size(); ++index) {
            const auto slotAddress64 = absoluteIat + index * 4U;
            if (slotAddress64 > std::numeric_limits<std::uint32_t>::max()) {
                return failure("Import address slot exceeds the guest address space");
            }
            const auto slotAddress =
                static_cast<std::uint32_t>(slotAddress64);
            if (!usedIatSlots.insert(slotAddress).second) {
                return failure("Import descriptors contain overlapping IAT slots");
            }

            const auto resolution =
                registry.resolve(module.name, module.symbols[index]);
            if (resolution.status != ApiLookupStatus::found) {
                unresolved.push_back(UnresolvedImport{
                    module.name, module.symbols[index], resolution.status
                });
                continue;
            }
            if (resolution.guestAddress >
                std::numeric_limits<std::uint32_t>::max()) {
                return failure("Registered API address exceeds the PE32 guest address space");
            }
            const auto guestAddress =
                static_cast<std::uint32_t>(resolution.guestAddress);
            if (!memory.canExecute(guestAddress, 1U)) {
                return failure("Registered API address is not executable guest memory");
            }
            writes.push_back(PendingWrite{
                slotAddress, guestAddress, 0U
            });
        }
    }

    if (!unresolved.empty()) {
        ImportBindResult result{};
        result.unresolved = std::move(unresolved);
        result.error = "One or more imported APIs are not registered";
        return result;
    }
    if (writes.empty()) {
        ImportBindResult result{};
        result.valid = true;
        return result;
    }

    const cpu::MemoryPermissions temporaryPermissions{true, true, false};
    std::size_t protectedCount = 0U;
    for (const auto& region : regions) {
        if (!memory.protect(region.base, region.size, temporaryPermissions)) {
            for (std::size_t index = 0; index < protectedCount; ++index) {
                static_cast<void>(memory.protect(
                    regions[index].base, regions[index].size,
                    regions[index].original));
            }
            return failure("Could not temporarily enable IAT write access");
        }
        ++protectedCount;
    }

    for (auto& write : writes) {
        if (!memory.read32(write.address, write.previousValue)) {
            for (const auto& region : regions) {
                static_cast<void>(memory.protect(
                    region.base, region.size, region.original));
            }
            return failure("Could not snapshot the existing IAT contents");
        }
    }

    std::size_t writtenCount = 0U;
    for (const auto& write : writes) {
        if (!memory.write32(write.address, write.value)) {
            for (std::size_t index = 0; index < writtenCount; ++index) {
                static_cast<void>(memory.write32(
                    writes[index].address, writes[index].previousValue));
            }
            for (const auto& region : regions) {
                static_cast<void>(memory.protect(
                    region.base, region.size, region.original));
            }
            return failure("Could not write a resolved address into the IAT");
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
            static_cast<void>(memory.write32(
                write.address, write.previousValue));
        }
        for (const auto& region : regions) {
            static_cast<void>(memory.protect(
                region.base, region.size, region.original));
        }
        return failure("Could not restore final image memory permissions");
    }

    ImportBindResult result{};
    result.valid = true;
    result.boundCount = writes.size();
    return result;
}

} // namespace wincompat::runtime
