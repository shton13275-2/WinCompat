#include "wincompat/pe/PELoader64.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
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
constexpr std::uint32_t kRelocationDir64 = 10U;
constexpr std::uint64_t kAllocationGranularity = 0x10000ULL;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;

struct RegionPlan64 {
    std::uint64_t base{0U};
    std::uint64_t size{0U};
    std::uint32_t rawDataOffset{0U};
    std::uint32_t rawDataSize{0U};
    cpu::MemoryPermissions64 finalPermissions{};
    bool isHeader{false};
};

[[nodiscard]] LoadedImage64 failure(const char* message) {
    LoadedImage64 result{};
    result.error = message;
    return result;
}

[[nodiscard]] bool readMemoryU32(
    const cpu::Memory64& memory,
    std::uint64_t address,
    std::uint32_t& value) {
    std::array<std::uint8_t, 4U> bytes{};
    if (!memory.readBytes(address, bytes)) {
        return false;
    }
    value = static_cast<std::uint32_t>(bytes[0U]) |
        (static_cast<std::uint32_t>(bytes[1U]) << 8U) |
        (static_cast<std::uint32_t>(bytes[2U]) << 16U) |
        (static_cast<std::uint32_t>(bytes[3U]) << 24U);
    return true;
}

[[nodiscard]] bool applyBaseRelocations64(
    cpu::Memory64& memory,
    const ImageMetadata& image,
    std::uint64_t actualImageBase,
    std::uint64_t relocationDelta,
    std::string& error) {
    if (image.dataDirectories.size() <= kBaseRelocationDirectoryIndex) {
        if (relocationDelta != 0U) {
            error = "PE32+ image has no base-relocation directory";
            return false;
        }
        return true;
    }

    const auto directory =
        image.dataDirectories[kBaseRelocationDirectoryIndex];
    if ((directory.address == 0U) != (directory.size == 0U)) {
        error = "PE32+ base-relocation directory has an invalid address/size pair";
        return false;
    }
    if (directory.address == 0U) {
        if (relocationDelta != 0U) {
            error = "PE32+ image has no base-relocation directory";
            return false;
        }
        return true;
    }

    const auto directoryEnd =
        static_cast<std::uint64_t>(directory.address) + directory.size;
    if (directoryEnd > image.sizeOfImage) {
        error = "PE32+ base-relocation directory exceeds SizeOfImage";
        return false;
    }

    std::uint64_t cursor = directory.address;
    while (cursor < directoryEnd) {
        if (cursor > std::numeric_limits<std::uint64_t>::max() -
                         actualImageBase) {
            error = "PE32+ relocation block address overflows";
            return false;
        }
        const auto blockAddress = actualImageBase + cursor;
        std::uint32_t pageRva = 0U;
        std::uint32_t blockSize = 0U;
        if (!readMemoryU32(memory, blockAddress, pageRva) ||
            !readMemoryU32(memory, blockAddress + 4U, blockSize)) {
            error = "PE32+ relocation block is not present in mapped memory";
            return false;
        }

        const auto remaining = directoryEnd - cursor;
        if (blockSize < 8U || ((blockSize - 8U) % 2U) != 0U ||
            blockSize > remaining) {
            error = "PE32+ relocation block has an invalid size";
            return false;
        }
        if ((pageRva & 0x0FFFU) != 0U ||
            pageRva >= image.sizeOfImage) {
            error = "PE32+ relocation block has an invalid page RVA";
            return false;
        }

        for (std::uint32_t offset = 8U; offset < blockSize; offset += 2U) {
            std::array<std::uint8_t, 2U> encodedEntry{};
            if (!memory.readBytes(blockAddress + offset, encodedEntry)) {
                error = "Could not read a PE32+ base-relocation entry";
                return false;
            }
            const auto entry =
                static_cast<std::uint16_t>(encodedEntry[0U]) |
                static_cast<std::uint16_t>(
                    static_cast<std::uint16_t>(encodedEntry[1U]) << 8U);
            const auto type = static_cast<std::uint32_t>(entry >> 12U);
            const auto withinPage =
                static_cast<std::uint32_t>(entry & 0x0FFFU);

            if (type == kRelocationAbsolute) {
                continue;
            }
            if (type != kRelocationDir64) {
                error = "Unsupported PE32+ base-relocation type";
                return false;
            }

            const auto targetRva =
                static_cast<std::uint64_t>(pageRva) + withinPage;
            if (targetRva + 8U > image.sizeOfImage) {
                error = "PE32+ relocation target exceeds SizeOfImage";
                return false;
            }
            if (targetRva >
                std::numeric_limits<std::uint64_t>::max() - actualImageBase) {
                error = "PE32+ relocation target address overflows";
                return false;
            }
            const auto targetAddress = actualImageBase + targetRva;
            std::uint64_t originalValue = 0U;
            if (!memory.read64(targetAddress, originalValue)) {
                error = "PE32+ relocation target is not in mapped memory";
                return false;
            }
            if (relocationDelta != 0U &&
                !memory.write64(targetAddress, originalValue + relocationDelta)) {
                error = "Could not apply a PE32+ DIR64 relocation";
                return false;
            }
        }

        cursor += blockSize;
    }

    if (cursor != directoryEnd) {
        error = "PE32+ relocation directory is not fully consumed";
        return false;
    }
    return true;
}

} // namespace

LoadedImage64 loadPE32Plus(
    std::span<const std::uint8_t> file,
    cpu::Memory64& memory,
    const PE32PlusLoadOptions& options) {
    const auto metadata = loadMetadata(file);
    if (!metadata.valid) {
        return failure(metadata.error.c_str());
    }
    if (metadata.image.architecture != Architecture::x64) {
        return failure("Only PE32+ x64 images can be mapped by this loader");
    }
    if (metadata.image.imageBase == 0U ||
        metadata.image.imageBase > kMaximumUserAddress) {
        return failure("PE32+ preferred image base is outside user address space");
    }
    if (metadata.image.sizeOfImage == 0U ||
        metadata.image.sizeOfHeaders == 0U ||
        metadata.image.sizeOfHeaders > file.size()) {
        return failure("PE32+ image has invalid image/header sizes");
    }

    const auto preferredBase = metadata.image.imageBase;
    const auto base = options.requestedImageBase.value_or(preferredBase);
    if (base == 0U || base > kMaximumUserAddress ||
        (base % kAllocationGranularity) != 0U) {
        return failure("Requested PE32+ image base must be user-space and 64 KiB aligned");
    }

    const auto imageSize = static_cast<std::uint64_t>(metadata.image.sizeOfImage);
    if (imageSize > (kMaximumUserAddress + 1U) - base) {
        return failure("PE32+ image range exceeds the canonical user address space");
    }
    const auto imageEnd = base + imageSize;
    const auto relocationDelta = base - preferredBase;

    std::vector<RegionPlan64> plans;
    plans.reserve(metadata.image.sections.size() + 1U);
    plans.push_back(RegionPlan64{
        base,
        metadata.image.sizeOfHeaders,
        0U,
        metadata.image.sizeOfHeaders,
        cpu::MemoryPermissions64{true, false, false},
        true
    });

    std::vector<std::pair<std::uint64_t, std::uint64_t>> occupied;
    occupied.reserve(metadata.image.sections.size() + 1U);
    occupied.emplace_back(base, base + metadata.image.sizeOfHeaders);

    std::vector<LoadedSection64> loadedSections;
    loadedSections.reserve(metadata.image.sections.size());

    bool entryPointIsExecutable = metadata.image.entryPointRva == 0U;
    for (const auto& section : metadata.image.sections) {
        const auto mappedSize =
            std::max(section.virtualSize, section.rawDataSize);
        const auto sectionEndRva =
            static_cast<std::uint64_t>(section.virtualAddress) + mappedSize;
        if (sectionEndRva > metadata.image.sizeOfImage) {
            return failure("PE32+ section mapping exceeds SizeOfImage");
        }

        const auto sectionBase =
            base + static_cast<std::uint64_t>(section.virtualAddress);
        const auto sectionEnd = sectionBase + mappedSize;
        if (sectionBase > kMaximumUserAddress ||
            (mappedSize != 0U && sectionEnd > imageEnd)) {
            return failure("PE32+ section mapping exceeds user address space");
        }
        if (mappedSize != 0U) {
            occupied.emplace_back(sectionBase, sectionEnd);
        }

        const bool readable =
            (section.characteristics & kSectionMemRead) != 0U;
        const bool writable =
            (section.characteristics & kSectionMemWrite) != 0U;
        const bool executable =
            (section.characteristics & kSectionMemExecute) != 0U;
        if (writable && executable) {
            return failure("Writable and executable PE32+ sections are not allowed");
        }

        if (metadata.image.entryPointRva != 0U &&
            section.virtualAddress <= metadata.image.entryPointRva &&
            metadata.image.entryPointRva < sectionEndRva &&
            executable) {
            entryPointIsExecutable = true;
        }

        loadedSections.push_back(LoadedSection64{
            section.name,
            sectionBase,
            section.virtualAddress,
            mappedSize,
            section.rawDataSize,
            section.characteristics
        });

        if (mappedSize != 0U) {
            plans.push_back(RegionPlan64{
                sectionBase,
                mappedSize,
                section.rawDataOffset,
                section.rawDataSize,
                cpu::MemoryPermissions64{readable, writable, executable},
                false
            });
        }
    }

    if (!entryPointIsExecutable) {
        return failure("PE32+ entry point is not inside an executable section");
    }

    std::sort(occupied.begin(), occupied.end(),
        [](const auto& left, const auto& right) {
            return left.first < right.first;
        });
    for (std::size_t index = 1U; index < occupied.size(); ++index) {
        if (occupied[index].first < occupied[index - 1U].second) {
            return failure("PE32+ header and section mappings overlap");
        }
    }

    std::vector<RegionPlan64> mapped;
    mapped.reserve(plans.size());
    const auto rollback = [&memory, &mapped]() {
        for (auto iterator = mapped.rbegin(); iterator != mapped.rend();
             ++iterator) {
            static_cast<void>(memory.unmap(iterator->base, iterator->size));
        }
    };

    for (const auto& plan : plans) {
        if (!memory.map(
                plan.base, plan.size,
                cpu::MemoryPermissions64{true, true, false})) {
            rollback();
            return failure("64-bit guest memory capacity or mapping conflict");
        }
        mapped.push_back(plan);
    }

    for (const auto& plan : plans) {
        if (plan.isHeader) {
            if (!memory.writeBytes(
                    plan.base,
                    file.first(static_cast<std::size_t>(plan.size)))) {
                rollback();
                return failure("Could not copy PE32+ headers into guest memory");
            }
        } else if (plan.rawDataSize != 0U) {
            const auto rawBytes = file.subspan(
                static_cast<std::size_t>(plan.rawDataOffset),
                static_cast<std::size_t>(plan.rawDataSize));
            if (!memory.writeBytes(plan.base, rawBytes)) {
                rollback();
                return failure("Could not copy a PE32+ section into guest memory");
            }
        }
    }

    std::string relocationError;
    if (!applyBaseRelocations64(
            memory, metadata.image, base, relocationDelta, relocationError)) {
        rollback();
        return failure(relocationError.c_str());
    }

    for (const auto& plan : plans) {
        if (!memory.protect(plan.base, plan.size, plan.finalPermissions)) {
            rollback();
            return failure("Could not apply final PE32+ memory permissions");
        }
    }

    LoadedImage64 result{};
    result.valid = true;
    result.imageBase = base;
    result.hasEntryPoint = metadata.image.entryPointRva != 0U;
    if (result.hasEntryPoint) {
        result.entryPoint = base + metadata.image.entryPointRva;
    }
    result.sections = std::move(loadedSections);
    return result;
}

} // namespace wincompat::pe
