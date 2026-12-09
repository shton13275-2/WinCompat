#include "wincompat/pe/PELoader.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace wincompat::pe {
namespace {

constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
constexpr std::uint32_t kSectionMemRead = 0x40000000U;
constexpr std::uint32_t kSectionMemWrite = 0x80000000U;
constexpr std::size_t kBaseRelocationDirectoryIndex = 5U;
constexpr std::uint32_t kRelocationAbsolute = 0U;
constexpr std::uint32_t kRelocationHighLow = 3U;
constexpr std::uint32_t kAllocationGranularity = 0x10000U;

struct RegionPlan {
    std::uint32_t base{0};
    std::uint32_t size{0};
    std::uint32_t rawDataOffset{0};
    std::uint32_t rawDataSize{0};
    cpu::MemoryPermissions finalPermissions{};
    bool isHeader{false};
};

[[nodiscard]] LoadedImage32 failure(const char* message) {
    LoadedImage32 result{};
    result.error = message;
    return result;
}

[[nodiscard]] bool applyBaseRelocations(
    cpu::Memory32& memory,
    const ImageMetadata& image,
    std::uint32_t actualImageBase,
    std::uint32_t relocationDelta,
    std::string& error) {
    if (image.dataDirectories.size() <= kBaseRelocationDirectoryIndex) {
        if (relocationDelta != 0U) {
            error = "Image has no base-relocation directory";
            return false;
        }
        return true;
    }

    const auto directory =
        image.dataDirectories[kBaseRelocationDirectoryIndex];
    if ((directory.address == 0U) != (directory.size == 0U)) {
        error = "Base-relocation directory has an invalid address/size pair";
        return false;
    }
    if (directory.address == 0U) {
        if (relocationDelta != 0U) {
            error = "Image has no base-relocation directory";
            return false;
        }
        return true;
    }

    const auto directoryEnd =
        static_cast<std::uint64_t>(directory.address) + directory.size;
    if (directoryEnd > image.sizeOfImage) {
        error = "Base-relocation directory exceeds SizeOfImage";
        return false;
    }

    std::uint64_t cursor = directory.address;
    while (cursor < directoryEnd) {
        const auto blockAddress =
            static_cast<std::uint64_t>(actualImageBase) + cursor;
        if (blockAddress > std::numeric_limits<std::uint32_t>::max() ||
            blockAddress + 8U >
                static_cast<std::uint64_t>(
                    std::numeric_limits<std::uint32_t>::max()) + 1U) {
            error = "Base-relocation block address exceeds the 32-bit space";
            return false;
        }

        std::uint32_t pageRva = 0U;
        std::uint32_t blockSize = 0U;
        if (!memory.read32(static_cast<std::uint32_t>(blockAddress), pageRva) ||
            !memory.read32(static_cast<std::uint32_t>(blockAddress + 4U),
                           blockSize)) {
            error = "Base-relocation block is not present in mapped memory";
            return false;
        }

        const auto remaining = directoryEnd - cursor;
        if (blockSize < 8U || ((blockSize - 8U) % 2U) != 0U ||
            blockSize > remaining) {
            error = "Base-relocation block has an invalid size";
            return false;
        }
        if ((pageRva & 0x0FFFU) != 0U ||
            pageRva >= image.sizeOfImage) {
            error = "Base-relocation block has an invalid page RVA";
            return false;
        }

        for (std::uint32_t offset = 8U; offset < blockSize; offset += 2U) {
            const auto entryAddress = blockAddress + offset;
            if (entryAddress + 2U >
                static_cast<std::uint64_t>(
                    std::numeric_limits<std::uint32_t>::max()) + 1U) {
                error = "Base-relocation entry exceeds the 32-bit space";
                return false;
            }

            std::array<std::uint8_t, 2> encodedEntry{};
            if (!memory.readBytes(
                    static_cast<std::uint32_t>(entryAddress), encodedEntry)) {
                error = "Could not read a base-relocation entry";
                return false;
            }
            const auto entry =
                static_cast<std::uint16_t>(encodedEntry[0]) |
                static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(encodedEntry[1]) << 8U);
            const auto type = static_cast<std::uint32_t>(entry >> 12U);
            const auto withinPage =
                static_cast<std::uint32_t>(entry & 0x0FFFU);

            if (type == kRelocationAbsolute) {
                continue;
            }
            if (type != kRelocationHighLow) {
                error = "Unsupported PE32 base-relocation type";
                return false;
            }

            const auto targetRva =
                static_cast<std::uint64_t>(pageRva) + withinPage;
            if (targetRva + 4U > image.sizeOfImage) {
                error = "Base-relocation target exceeds SizeOfImage";
                return false;
            }
            const auto targetAddress =
                static_cast<std::uint64_t>(actualImageBase) + targetRva;
            if (targetAddress >
                std::numeric_limits<std::uint32_t>::max()) {
                error = "Base-relocation target exceeds the 32-bit space";
                return false;
            }

            std::uint32_t originalValue = 0U;
            if (!memory.read32(static_cast<std::uint32_t>(targetAddress),
                               originalValue)) {
                error = "Base-relocation target is not in mapped memory";
                return false;
            }
            if (relocationDelta != 0U &&
                !memory.write32(
                    static_cast<std::uint32_t>(targetAddress),
                    static_cast<std::uint32_t>(originalValue +
                                               relocationDelta))) {
                error = "Could not apply a PE32 HIGHLOW relocation";
                return false;
            }
        }

        cursor += blockSize;
    }

    return cursor == directoryEnd;
}

} // namespace

LoadedImage32 loadPE32(std::span<const std::uint8_t> file,
                       cpu::Memory32& memory,
                       const PE32LoadOptions& options) {
    const auto metadata = loadMetadata(file);
    if (!metadata.valid) {
        return failure(metadata.error.c_str());
    }
    if (metadata.image.architecture != Architecture::x86) {
        return failure("Only PE32 x86 images can be mapped by this loader");
    }
    if (metadata.image.imageBase >
        std::numeric_limits<std::uint32_t>::max()) {
        return failure("PE32 image base exceeds the 32-bit address space");
    }

    const auto preferredBase =
        static_cast<std::uint32_t>(metadata.image.imageBase);
    const auto base = options.requestedImageBase.value_or(preferredBase);
    if (options.requestedImageBase.has_value() &&
        (base == 0U || (base % kAllocationGranularity) != 0U)) {
        return failure("Requested PE32 image base must be nonzero and 64 KiB aligned");
    }

    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(
            std::numeric_limits<std::uint32_t>::max()) + 1U;
    const auto imageBase = static_cast<std::uint64_t>(base);
    const auto imageEnd =
        imageBase + static_cast<std::uint64_t>(metadata.image.sizeOfImage);
    if (imageEnd > kAddressSpaceEnd) {
        return failure("PE32 image range exceeds the 32-bit address space");
    }

    const auto relocationDelta =
        static_cast<std::uint32_t>(base - preferredBase);
    std::vector<RegionPlan> plans;
    plans.reserve(metadata.image.sections.size() + 1U);
    plans.push_back(RegionPlan{
        base,
        metadata.image.sizeOfHeaders,
        0U,
        metadata.image.sizeOfHeaders,
        cpu::MemoryPermissions{true, false, false},
        true
    });

    std::vector<std::pair<std::uint64_t, std::uint64_t>> occupied;
    occupied.reserve(metadata.image.sections.size() + 1U);
    occupied.emplace_back(
        imageBase,
        imageBase + static_cast<std::uint64_t>(metadata.image.sizeOfHeaders));

    std::vector<LoadedSection32> loadedSections;
    loadedSections.reserve(metadata.image.sections.size());

    bool entryPointIsExecutable = metadata.image.entryPointRva == 0U;
    for (const auto& section : metadata.image.sections) {
        const auto mappedSize =
            std::max(section.virtualSize, section.rawDataSize);
        const auto sectionEndRva =
            static_cast<std::uint64_t>(section.virtualAddress) + mappedSize;
        if (sectionEndRva > metadata.image.sizeOfImage) {
            return failure("Section mapping exceeds SizeOfImage");
        }

        const auto sectionBase =
            imageBase + static_cast<std::uint64_t>(section.virtualAddress);
        const auto sectionEnd = sectionBase + mappedSize;
        if (sectionBase > std::numeric_limits<std::uint32_t>::max()) {
            return failure("Section base exceeds the 32-bit address space");
        }
        if (mappedSize != 0U) {
            if (sectionEnd > kAddressSpaceEnd) {
                return failure("Section mapping exceeds the 32-bit address space");
            }
            occupied.emplace_back(sectionBase, sectionEnd);
        }

        const bool readable =
            (section.characteristics & kSectionMemRead) != 0U;
        const bool writable =
            (section.characteristics & kSectionMemWrite) != 0U;
        const bool executable =
            (section.characteristics & kSectionMemExecute) != 0U;
        if (writable && executable) {
            return failure("Writable and executable sections are not allowed");
        }

        if (metadata.image.entryPointRva != 0U &&
            section.virtualAddress <= metadata.image.entryPointRva &&
            metadata.image.entryPointRva < sectionEndRva &&
            executable) {
            entryPointIsExecutable = true;
        }

        loadedSections.push_back(LoadedSection32{
            section.name,
            static_cast<std::uint32_t>(sectionBase),
            section.virtualAddress,
            mappedSize,
            section.rawDataSize,
            section.characteristics
        });

        if (mappedSize != 0U) {
            plans.push_back(RegionPlan{
                static_cast<std::uint32_t>(sectionBase),
                mappedSize,
                section.rawDataOffset,
                section.rawDataSize,
                cpu::MemoryPermissions{readable, writable, executable},
                false
            });
        }
    }

    if (!entryPointIsExecutable) {
        return failure("Entry point is not inside an executable section");
    }

    std::sort(occupied.begin(), occupied.end(),
              [](const auto& left, const auto& right) {
                  return left.first < right.first;
              });
    for (std::size_t index = 1; index < occupied.size(); ++index) {
        if (occupied[index].first < occupied[index - 1U].second) {
            return failure("PE header and section mappings overlap");
        }
    }

    std::vector<RegionPlan> mapped;
    mapped.reserve(plans.size());
    const auto rollback = [&memory, &mapped]() {
        for (auto iterator = mapped.rbegin(); iterator != mapped.rend();
             ++iterator) {
            static_cast<void>(memory.unmap(iterator->base, iterator->size));
        }
    };

    for (const auto& plan : plans) {
        if (!memory.map(plan.base, plan.size,
                        cpu::MemoryPermissions{true, true, false})) {
            rollback();
            return failure("Guest memory capacity or mapping conflict");
        }
        mapped.push_back(plan);
    }

    for (const auto& plan : plans) {
        if (plan.isHeader) {
            if (!memory.writeBytes(
                    plan.base,
                    file.first(static_cast<std::size_t>(plan.size)))) {
                rollback();
                return failure("Could not copy PE headers into guest memory");
            }
        } else if (plan.rawDataSize != 0U) {
            const auto rawBytes = file.subspan(
                static_cast<std::size_t>(plan.rawDataOffset),
                static_cast<std::size_t>(plan.rawDataSize));
            if (!memory.writeBytes(plan.base, rawBytes)) {
                rollback();
                return failure("Could not copy a PE section into guest memory");
            }
        }
    }

    std::string relocationError;
    if (!applyBaseRelocations(memory, metadata.image, base,
                              relocationDelta, relocationError)) {
        rollback();
        return failure(relocationError.c_str());
    }

    for (const auto& plan : plans) {
        if (!memory.protect(plan.base, plan.size,
                            plan.finalPermissions)) {
            rollback();
            return failure("Could not apply final guest memory permissions");
        }
    }

    LoadedImage32 result{};
    result.valid = true;
    result.imageBase = base;
    result.hasEntryPoint = metadata.image.entryPointRva != 0U;
    if (result.hasEntryPoint) {
        result.entryPoint = static_cast<std::uint32_t>(
            imageBase + metadata.image.entryPointRva);
    }
    result.sections = std::move(loadedSections);
    return result;
}

} // namespace wincompat::pe
