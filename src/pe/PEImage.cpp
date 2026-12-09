#include "wincompat/pe/PEImage.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace wincompat::pe {
namespace {

constexpr std::size_t kCoffHeaderSize = 20;
constexpr std::size_t kSectionHeaderSize = 40;
constexpr std::uint16_t kMaximumSectionCount = 96;
constexpr std::size_t kStandardDirectoryCount = 16;

[[nodiscard]] bool hasRange(std::span<const std::uint8_t> bytes,
                            std::size_t offset,
                            std::size_t length) {
    return offset <= bytes.size() && length <= bytes.size() - offset;
}

[[nodiscard]] std::uint16_t readU16(std::span<const std::uint8_t> bytes,
                                    std::size_t offset) {
    return static_cast<std::uint16_t>(bytes[offset]) |
           static_cast<std::uint16_t>(
               static_cast<std::uint16_t>(bytes[offset + 1]) << 8U);
}

[[nodiscard]] std::uint32_t readU32(std::span<const std::uint8_t> bytes,
                                    std::size_t offset) {
    return static_cast<std::uint32_t>(bytes[offset]) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 3]) << 24U);
}

[[nodiscard]] std::uint64_t readU64(std::span<const std::uint8_t> bytes,
                                    std::size_t offset) {
    return static_cast<std::uint64_t>(readU32(bytes, offset)) |
           (static_cast<std::uint64_t>(readU32(bytes, offset + 4)) << 32U);
}

[[nodiscard]] ImageMetadataResult failure(const char* message) {
    ImageMetadataResult result{};
    result.error = message;
    return result;
}

} // namespace

ImageMetadataResult loadMetadata(std::span<const std::uint8_t> bytes) {
    const auto parsed = inspect(bytes);
    if (!parsed.valid) {
        return failure(parsed.error.c_str());
    }

    const auto peOffset = static_cast<std::size_t>(readU32(bytes, 0x3C));
    if (!hasRange(bytes, peOffset, kCoffHeaderSize + 4)) {
        return failure("Truncated COFF or optional header");
    }

    const auto sectionCount = readU16(bytes, peOffset + 6);
    const auto optionalHeaderSize = readU16(bytes, peOffset + 20);
    const auto optionalOffset = peOffset + 4 + kCoffHeaderSize;

    if (sectionCount == 0 || sectionCount > kMaximumSectionCount) {
        return failure("Invalid section count");
    }
    if (!hasRange(bytes, optionalOffset, optionalHeaderSize)) {
        return failure("Truncated optional header");
    }

    const bool is64Bit = parsed.architecture == Architecture::x64;
    const std::size_t minimumOptionalSize = is64Bit ? 112U : 96U;
    const std::size_t imageBaseOffset = is64Bit ? 24U : 28U;
    const std::size_t imageBaseSize = is64Bit ? 8U : 4U;
    const std::size_t directoryCountOffset = is64Bit ? 108U : 92U;
    const std::size_t directoryTableOffset = is64Bit ? 112U : 96U;

    if (optionalHeaderSize < minimumOptionalSize ||
        !hasRange(bytes, optionalOffset, minimumOptionalSize)) {
        return failure("Optional header is too small for its PE format");
    }

    ImageMetadata image{};
    image.architecture = parsed.architecture;
    image.machine = parsed.machine;
    image.fileCharacteristics = readU16(bytes, peOffset + 22);
    image.entryPointRva = readU32(bytes, optionalOffset + 16);
    image.imageBase = imageBaseSize == 8
                          ? readU64(bytes, optionalOffset + imageBaseOffset)
                          : readU32(bytes, optionalOffset + imageBaseOffset);
    image.sectionAlignment = readU32(bytes, optionalOffset + 32);
    image.fileAlignment = readU32(bytes, optionalOffset + 36);
    image.sizeOfImage = readU32(bytes, optionalOffset + 56);
    image.sizeOfHeaders = readU32(bytes, optionalOffset + 60);

    if (image.sectionAlignment == 0 || image.fileAlignment == 0 ||
        image.sizeOfImage == 0 || image.sizeOfHeaders == 0) {
        return failure("Invalid image size or alignment fields");
    }
    if (image.sizeOfHeaders > bytes.size() ||
        image.sizeOfHeaders > image.sizeOfImage) {
        return failure("Header size exceeds file or image bounds");
    }
    if (image.entryPointRva != 0 &&
        image.entryPointRva >= image.sizeOfImage) {
        return failure("Entry point is outside the image");
    }

    const auto directoryCount =
        readU32(bytes, optionalOffset + directoryCountOffset);
    const auto availableDirectoryCount =
        (static_cast<std::size_t>(optionalHeaderSize) - directoryTableOffset) / 8U;
    if (directoryCount > availableDirectoryCount) {
        return failure("Data directory table exceeds optional header");
    }

    const auto directoriesToRead =
        std::min<std::size_t>(directoryCount, kStandardDirectoryCount);
    image.dataDirectories.reserve(directoriesToRead);
    for (std::size_t index = 0; index < directoriesToRead; ++index) {
        const auto offset = optionalOffset + directoryTableOffset + index * 8U;
        const DataDirectory directory{readU32(bytes, offset),
                                      readU32(bytes, offset + 4)};
        if (directory.address != 0 && directory.size != 0) {
            if (index == 4U) {
                // The certificate-table address is a file offset, not an RVA.
                if (!hasRange(bytes, directory.address, directory.size)) {
                    return failure("Certificate directory exceeds file bounds");
                }
            } else if (directory.address >= image.sizeOfImage ||
                       directory.size > image.sizeOfImage - directory.address) {
                return failure("Data directory exceeds image bounds");
            }
        }
        image.dataDirectories.push_back(directory);
    }

    const auto sectionTableOffset = optionalOffset + optionalHeaderSize;
    const auto sectionTableSize =
        static_cast<std::size_t>(sectionCount) * kSectionHeaderSize;
    if (!hasRange(bytes, sectionTableOffset, sectionTableSize)) {
        return failure("Truncated section table");
    }
    const auto sectionTableEnd = sectionTableOffset + sectionTableSize;
    if (sectionTableEnd > image.sizeOfHeaders) {
        return failure("Section table extends beyond SizeOfHeaders");
    }

    image.sections.reserve(sectionCount);
    for (std::size_t index = 0; index < sectionCount; ++index) {
        const auto offset = sectionTableOffset + index * kSectionHeaderSize;
        std::size_t nameLength = 0;
        while (nameLength < 8U && bytes[offset + nameLength] != 0) {
            ++nameLength;
        }

        Section section{};
        section.name.assign(
            reinterpret_cast<const char*>(bytes.data() + offset), nameLength);
        section.virtualSize = readU32(bytes, offset + 8);
        section.virtualAddress = readU32(bytes, offset + 12);
        section.rawDataSize = readU32(bytes, offset + 16);
        section.rawDataOffset = readU32(bytes, offset + 20);
        section.characteristics = readU32(bytes, offset + 36);

        if (section.rawDataSize != 0) {
            if (section.rawDataOffset < image.sizeOfHeaders ||
                !hasRange(bytes, section.rawDataOffset, section.rawDataSize)) {
                return failure("Section raw data exceeds file bounds");
            }
        }

        const auto virtualSpan =
            std::max(section.virtualSize, section.rawDataSize);
        const auto virtualEnd =
            static_cast<std::uint64_t>(section.virtualAddress) + virtualSpan;
        if (virtualSpan != 0 && virtualEnd > image.sizeOfImage) {
            return failure("Section virtual range exceeds image bounds");
        }

        image.sections.push_back(std::move(section));
    }

    ImageMetadataResult result{};
    result.valid = true;
    result.image = std::move(image);
    return result;
}

} // namespace wincompat::pe
