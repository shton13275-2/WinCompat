#include "wincompat/pe/PELoader.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace wincompat::pe {
namespace {

constexpr std::uint32_t kSectionMemExecute = 0x20000000U;
constexpr std::uint32_t kSectionMemRead = 0x40000000U;
constexpr std::uint32_t kSectionMemWrite = 0x80000000U;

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

} // namespace

LoadedImage32 loadPE32(std::span<const std::uint8_t> file,
                       cpu::Memory32& memory) {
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

    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(
            std::numeric_limits<std::uint32_t>::max()) + 1U;
    const auto imageBase = metadata.image.imageBase;
    const auto imageEnd =
        imageBase + static_cast<std::uint64_t>(metadata.image.sizeOfImage);
    if (imageEnd > kAddressSpaceEnd) {
        return failure("PE32 image range exceeds the 32-bit address space");
    }

    const auto base = static_cast<std::uint32_t>(imageBase);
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
