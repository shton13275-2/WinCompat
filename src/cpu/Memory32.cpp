#include "wincompat/cpu/Memory32.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace wincompat::cpu {

Memory32::Memory32(std::size_t capacityBytes)
    : capacityBytes_(capacityBytes) {}

bool Memory32::map(std::uint32_t base,
                   std::uint32_t size,
                   MemoryPermissions permissions) noexcept {
    if (size == 0U || mappedBytes_ > capacityBytes_) {
        return false;
    }

    const auto begin = static_cast<std::uint64_t>(base);
    const auto end = begin + static_cast<std::uint64_t>(size);
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) +
        1U;
    if (end > kAddressSpaceEnd ||
        static_cast<std::size_t>(size) > capacityBytes_ - mappedBytes_) {
        return false;
    }

    for (const auto& region : regions_) {
        const auto regionBegin = static_cast<std::uint64_t>(region.base);
        const auto regionEnd =
            regionBegin + static_cast<std::uint64_t>(region.bytes.size());
        if (begin < regionEnd && regionBegin < end) {
            return false;
        }
    }

    try {
        Region region{};
        region.base = base;
        region.bytes.resize(static_cast<std::size_t>(size), 0U);
        region.permissions = permissions;
        regions_.push_back(std::move(region));
    } catch (const std::bad_alloc&) {
        return false;
    } catch (const std::length_error&) {
        return false;
    }

    mappedBytes_ += static_cast<std::size_t>(size);
    return true;
}

bool Memory32::unmap(std::uint32_t base, std::uint32_t size) noexcept {
    if (size == 0U) {
        return false;
    }
    const auto begin = static_cast<std::uint64_t>(base);
    const auto end = begin + static_cast<std::uint64_t>(size);
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1U;
    if (end > kAddressSpaceEnd) {
        return false;
    }

    try {
        std::vector<std::size_t> selected;
        auto cursor = begin;
        while (cursor < end) {
            std::size_t regionIndex = regions_.size();
            std::uint64_t regionEnd = cursor;
            for (std::size_t index = 0U; index < regions_.size(); ++index) {
                const auto regionBegin =
                    static_cast<std::uint64_t>(regions_[index].base);
                if (regionBegin == cursor) {
                    regionIndex = index;
                    regionEnd = regionBegin +
                        static_cast<std::uint64_t>(regions_[index].bytes.size());
                    break;
                }
            }
            if (regionIndex == regions_.size() || regionEnd > end) {
                return false;
            }
            selected.push_back(regionIndex);
            cursor = regionEnd;
        }
        if (cursor != end) {
            return false;
        }

        // Erase from the highest vector index so earlier indices remain valid.
        std::sort(selected.begin(), selected.end(),
                  [](std::size_t left, std::size_t right) {
                      return left > right;
                  });
        for (const auto index : selected) {
            regions_.erase(
                regions_.begin() + static_cast<std::ptrdiff_t>(index));
        }
        mappedBytes_ -= static_cast<std::size_t>(size);
        return true;
    } catch (...) {
        return false;
    }
}

bool Memory32::protect(std::uint32_t base,
                       std::uint32_t size,
                       MemoryPermissions permissions) noexcept {
    if (size == 0U) {
        return false;
    }

    const auto begin = static_cast<std::uint64_t>(base);
    const auto end = begin + static_cast<std::uint64_t>(size);
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1U;
    if (end > kAddressSpaceEnd) {
        return false;
    }

    struct Replacement {
        std::size_t index{0U};
        std::vector<Region> segments;
    };

    try {
        std::vector<std::size_t> selected;
        auto cursor = begin;
        while (cursor < end) {
            std::size_t regionIndex = regions_.size();
            std::uint64_t regionEnd = cursor;
            for (std::size_t index = 0U; index < regions_.size(); ++index) {
                const auto regionBegin =
                    static_cast<std::uint64_t>(regions_[index].base);
                const auto candidateEnd = regionBegin +
                    static_cast<std::uint64_t>(regions_[index].bytes.size());
                if (regionBegin <= cursor && cursor < candidateEnd) {
                    regionIndex = index;
                    regionEnd = candidateEnd;
                    break;
                }
            }
            if (regionIndex == regions_.size()) {
                return false;
            }
            selected.push_back(regionIndex);
            cursor = std::min(end, regionEnd);
        }

        std::vector<Replacement> replacements;
        replacements.reserve(selected.size());
        for (const auto index : selected) {
            const auto& original = regions_[index];
            const auto originalBegin =
                static_cast<std::uint64_t>(original.base);
            const auto originalEnd = originalBegin +
                static_cast<std::uint64_t>(original.bytes.size());
            const auto protectedBegin = std::max(begin, originalBegin);
            const auto protectedEnd = std::min(end, originalEnd);

            Replacement replacement{};
            replacement.index = index;
            replacement.segments.reserve(3U);

            const auto appendSegment = [&replacement, &original](
                std::uint64_t segmentBegin,
                std::uint64_t segmentEnd,
                MemoryPermissions segmentPermissions) {
                if (segmentBegin >= segmentEnd) {
                    return;
                }
                const auto offset = static_cast<std::size_t>(
                    segmentBegin - static_cast<std::uint64_t>(original.base));
                const auto length = static_cast<std::size_t>(
                    segmentEnd - segmentBegin);
                Region segment{};
                segment.base = static_cast<std::uint32_t>(segmentBegin);
                const auto first = original.bytes.begin() +
                    static_cast<std::ptrdiff_t>(offset);
                segment.bytes.assign(
                    first, first + static_cast<std::ptrdiff_t>(length));
                segment.permissions = segmentPermissions;
                replacement.segments.push_back(std::move(segment));
            };

            appendSegment(originalBegin, protectedBegin,
                          original.permissions);
            appendSegment(protectedBegin, protectedEnd, permissions);
            appendSegment(protectedEnd, originalEnd,
                          original.permissions);
            replacements.push_back(std::move(replacement));
        }

        // All potentially throwing copies and allocations finish before the
        // original region vector is moved, preserving state on failure.
        std::vector<Region> updated;
        updated.reserve(regions_.size() + selected.size() * 2U);
        for (std::size_t index = 0U; index < regions_.size(); ++index) {
            const auto replacement = std::find_if(
                replacements.begin(), replacements.end(),
                [index](const Replacement& item) {
                    return item.index == index;
                });
            if (replacement == replacements.end()) {
                updated.push_back(std::move(regions_[index]));
            } else {
                for (auto& segment : replacement->segments) {
                    updated.push_back(std::move(segment));
                }
            }
        }
        regions_.swap(updated);
        return true;
    } catch (...) {
        return false;
    }
}

bool Memory32::canExecute(std::uint32_t address,
                          std::size_t length) const noexcept {
    if (length == 0U) {
        return false;
    }
    const auto end = static_cast<std::uint64_t>(address) +
        static_cast<std::uint64_t>(length);
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1U;
    if (end > kAddressSpaceEnd) {
        return false;
    }
    auto cursor = static_cast<std::uint64_t>(address);
    while (cursor < end) {
        const auto* region = findRegion(static_cast<std::uint32_t>(cursor), 1U);
        if (region == nullptr || !region->permissions.executable) {
            return false;
        }
        const auto regionEnd = static_cast<std::uint64_t>(region->base) +
            static_cast<std::uint64_t>(region->bytes.size());
        cursor = std::min(end, regionEnd);
    }
    return true;
}

bool Memory32::canRead(std::uint32_t address,
                       std::size_t length) const noexcept {
    if (length == 0U) {
        return false;
    }
    const auto end = static_cast<std::uint64_t>(address) +
        static_cast<std::uint64_t>(length);
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1U;
    if (end > kAddressSpaceEnd) {
        return false;
    }
    auto cursor = static_cast<std::uint64_t>(address);
    while (cursor < end) {
        const auto* region = findRegion(static_cast<std::uint32_t>(cursor), 1U);
        if (region == nullptr || !region->permissions.readable) {
            return false;
        }
        const auto regionEnd = static_cast<std::uint64_t>(region->base) +
            static_cast<std::uint64_t>(region->bytes.size());
        cursor = std::min(end, regionEnd);
    }
    return true;
}

bool Memory32::canWrite(std::uint32_t address,
                        std::size_t length) const noexcept {
    if (length == 0U) {
        return false;
    }
    const auto end = static_cast<std::uint64_t>(address) +
        static_cast<std::uint64_t>(length);
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1U;
    if (end > kAddressSpaceEnd) {
        return false;
    }
    auto cursor = static_cast<std::uint64_t>(address);
    while (cursor < end) {
        const auto* region = findRegion(static_cast<std::uint32_t>(cursor), 1U);
        if (region == nullptr || !region->permissions.writable) {
            return false;
        }
        const auto regionEnd = static_cast<std::uint64_t>(region->base) +
            static_cast<std::uint64_t>(region->bytes.size());
        cursor = std::min(end, regionEnd);
    }
    return true;
}

bool Memory32::permissionsAt(
    std::uint32_t address,
    MemoryPermissions& permissions) const noexcept {
    const auto* region = findRegion(address, 1U);
    if (region == nullptr) {
        return false;
    }
    permissions = region->permissions;
    return true;
}

bool Memory32::queryRegion(
    std::uint32_t address, MemoryRegionInfo32& info) const noexcept {
    const auto* region = findRegion(address, 1U);
    if (region == nullptr) return false;
    info.base = region->base;
    info.size = static_cast<std::uint32_t>(region->bytes.size());
    info.permissions = region->permissions;
    return true;
}

bool Memory32::queryAddressSpace(std::uint32_t address, MemoryRegionInfo32& info, bool& mapped) const noexcept {
    if (const auto* region = findRegion(address, 1U); region != nullptr) {
        info.base=region->base; info.size=static_cast<std::uint32_t>(region->bytes.size());
        info.permissions=region->permissions; mapped=true; return true;
    }
    constexpr std::uint64_t limit=0x100000000ULL;
    const auto point=static_cast<std::uint64_t>(address);
    std::uint64_t lower=0U, upper=limit;
    for (const auto& region:regions_) {
        const auto begin=static_cast<std::uint64_t>(region.base);
        const auto end=begin+static_cast<std::uint64_t>(region.bytes.size());
        if(end<=point && end>lower) lower=end;
        if(begin>point && begin<upper) upper=begin;
    }
    const auto length=upper-lower; if(length==0U) return false;
    info.base=static_cast<std::uint32_t>(lower);
    info.size=static_cast<std::uint32_t>(std::min<std::uint64_t>(length,std::numeric_limits<std::uint32_t>::max()));
    info.permissions=MemoryPermissions{false,false,false}; mapped=false; return info.size!=0U;
}

const Memory32::Region* Memory32::findRegion(
    std::uint32_t address,
    std::size_t length) const noexcept {
    if (length == 0U) {
        return nullptr;
    }

    const auto begin = static_cast<std::uint64_t>(address);
    const auto end = begin + static_cast<std::uint64_t>(length);
    for (const auto& region : regions_) {
        const auto regionBegin = static_cast<std::uint64_t>(region.base);
        const auto regionEnd =
            regionBegin + static_cast<std::uint64_t>(region.bytes.size());
        if (begin >= regionBegin && end <= regionEnd) {
            return &region;
        }
    }
    return nullptr;
}

Memory32::Region* Memory32::findRegion(
    std::uint32_t address,
    std::size_t length) noexcept {
    if (length == 0U) {
        return nullptr;
    }

    const auto begin = static_cast<std::uint64_t>(address);
    const auto end = begin + static_cast<std::uint64_t>(length);
    for (auto& region : regions_) {
        const auto regionBegin = static_cast<std::uint64_t>(region.base);
        const auto regionEnd =
            regionBegin + static_cast<std::uint64_t>(region.bytes.size());
        if (begin >= regionBegin && end <= regionEnd) {
            return &region;
        }
    }
    return nullptr;
}

bool Memory32::readBytes(
    std::uint32_t address,
    std::span<std::uint8_t> destination) const noexcept {
    if (destination.empty()) {
        return true;
    }
    const auto end = static_cast<std::uint64_t>(address) +
        static_cast<std::uint64_t>(destination.size());
    if (!canRead(address, destination.size())) {
        return false;
    }
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1U;
    if (end > kAddressSpaceEnd) {
        return false;
    }

    std::size_t copied = 0U;
    while (copied < destination.size()) {
        const auto current = static_cast<std::uint64_t>(address) + copied;
        const auto* region = findRegion(static_cast<std::uint32_t>(current), 1U);
        if (region == nullptr || !region->permissions.readable) {
            return false;
        }
        const auto regionEnd = static_cast<std::uint64_t>(region->base) +
            static_cast<std::uint64_t>(region->bytes.size());
        const auto chunk = static_cast<std::size_t>(
            std::min(end, regionEnd) - current);
        const auto offset = static_cast<std::size_t>(
            current - static_cast<std::uint64_t>(region->base));
        std::copy_n(
            region->bytes.begin() + static_cast<std::ptrdiff_t>(offset),
            chunk,
            destination.begin() + static_cast<std::ptrdiff_t>(copied));
        copied += chunk;
    }
    return true;
}

bool Memory32::readExecutableBytes(
    std::uint32_t address,
    std::span<std::uint8_t> destination) const noexcept {
    if (destination.empty()) {
        return true;
    }
    const auto end = static_cast<std::uint64_t>(address) +
        static_cast<std::uint64_t>(destination.size());
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1U;
    if (end > kAddressSpaceEnd) {
        return false;
    }

    std::size_t copied = 0U;
    while (copied < destination.size()) {
        const auto current = static_cast<std::uint64_t>(address) + copied;
        const auto* region = findRegion(static_cast<std::uint32_t>(current), 1U);
        if (region == nullptr || !region->permissions.executable) {
            return false;
        }
        const auto regionEnd = static_cast<std::uint64_t>(region->base) +
            static_cast<std::uint64_t>(region->bytes.size());
        const auto chunk = static_cast<std::size_t>(
            std::min(end, regionEnd) - current);
        const auto offset = static_cast<std::size_t>(
            current - static_cast<std::uint64_t>(region->base));
        std::copy_n(
            region->bytes.begin() + static_cast<std::ptrdiff_t>(offset),
            chunk,
            destination.begin() + static_cast<std::ptrdiff_t>(copied));
        copied += chunk;
    }
    return true;
}

bool Memory32::writeBytes(
    std::uint32_t address,
    std::span<const std::uint8_t> source) noexcept {
    if (source.empty()) {
        return true;
    }
    const auto end = static_cast<std::uint64_t>(address) +
        static_cast<std::uint64_t>(source.size());
    if (!canWrite(address, source.size())) {
        return false;
    }
    constexpr auto kAddressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1U;
    if (end > kAddressSpaceEnd) {
        return false;
    }

    std::size_t copied = 0U;
    while (copied < source.size()) {
        const auto current = static_cast<std::uint64_t>(address) + copied;
        auto* region = findRegion(static_cast<std::uint32_t>(current), 1U);
        if (region == nullptr || !region->permissions.writable) {
            return false;
        }
        const auto regionEnd = static_cast<std::uint64_t>(region->base) +
            static_cast<std::uint64_t>(region->bytes.size());
        const auto chunk = static_cast<std::size_t>(
            std::min(end, regionEnd) - current);
        const auto offset = static_cast<std::size_t>(
            current - static_cast<std::uint64_t>(region->base));
        std::copy_n(
            source.begin() + static_cast<std::ptrdiff_t>(copied),
            chunk,
            region->bytes.begin() + static_cast<std::ptrdiff_t>(offset));
        copied += chunk;
    }
    return true;
}

bool Memory32::read8(std::uint32_t address,
                     std::uint8_t& value) const noexcept {
    std::array<std::uint8_t, 1> bytes{};
    if (!readBytes(address, bytes)) {
        return false;
    }
    value = bytes[0];
    return true;
}

bool Memory32::write8(std::uint32_t address,
                      std::uint8_t value) noexcept {
    const std::array<std::uint8_t, 1> bytes{value};
    return writeBytes(address, bytes);
}

bool Memory32::read32(std::uint32_t address,
                      std::uint32_t& value) const noexcept {
    std::array<std::uint8_t, 4> bytes{};
    if (!readBytes(address, bytes)) {
        return false;
    }
    value = static_cast<std::uint32_t>(bytes[0]) |
            (static_cast<std::uint32_t>(bytes[1]) << 8U) |
            (static_cast<std::uint32_t>(bytes[2]) << 16U) |
            (static_cast<std::uint32_t>(bytes[3]) << 24U);
    return true;
}

bool Memory32::write32(std::uint32_t address,
                       std::uint32_t value) noexcept {
    const std::array<std::uint8_t, 4> bytes{
        static_cast<std::uint8_t>(value & 0xFFU),
        static_cast<std::uint8_t>((value >> 8U) & 0xFFU),
        static_cast<std::uint8_t>((value >> 16U) & 0xFFU),
        static_cast<std::uint8_t>((value >> 24U) & 0xFFU)
    };
    return writeBytes(address, bytes);
}

std::size_t Memory32::capacityBytes() const noexcept {
    return capacityBytes_;
}

std::size_t Memory32::mappedBytes() const noexcept {
    return mappedBytes_;
}

std::size_t Memory32::regionCount() const noexcept {
    return regions_.size();
}

Stack32::Stack32(Memory32& memory,
                 std::uint32_t base,
                 std::uint32_t size) noexcept {
    const auto top = static_cast<std::uint64_t>(base) +
                     static_cast<std::uint64_t>(size);
    if (size < 4U ||
        top > static_cast<std::uint64_t>(
                  std::numeric_limits<std::uint32_t>::max())) {
        return;
    }
    if (!memory.map(base, size, MemoryPermissions{true, true, false})) {
        return;
    }

    memory_ = &memory;
    base_ = base;
    top_ = static_cast<std::uint32_t>(top);
    stackPointer_ = top_;
}

bool Stack32::valid() const noexcept {
    return memory_ != nullptr;
}

bool Stack32::usesMemory(const Memory32& memory) const noexcept {
    return memory_ == &memory;
}

std::uint32_t Stack32::stackPointer() const noexcept {
    return stackPointer_;
}

std::uint32_t Stack32::base() const noexcept {
    return base_;
}

std::uint32_t Stack32::top() const noexcept {
    return top_;
}

bool Stack32::setStackPointer(std::uint32_t value) noexcept {
    if (!valid() || value < base_ || value > top_) {
        return false;
    }
    stackPointer_ = value;
    return true;
}

bool Stack32::push32(std::uint32_t value) noexcept {
    if (!valid() || stackPointer_ < base_ + 4U) {
        return false;
    }

    const auto nextStackPointer = stackPointer_ - 4U;
    if (!memory_->write32(nextStackPointer, value)) {
        return false;
    }
    stackPointer_ = nextStackPointer;
    return true;
}

bool Stack32::pop32(std::uint32_t& value) noexcept {
    if (!valid() ||
        static_cast<std::uint64_t>(stackPointer_) + 4U > top_) {
        return false;
    }

    std::uint32_t poppedValue = 0;
    if (!memory_->read32(stackPointer_, poppedValue)) {
        return false;
    }
    stackPointer_ += 4U;
    value = poppedValue;
    return true;
}

bool Stack32::pop32ToStackPointer() noexcept {
    if (!valid() ||
        static_cast<std::uint64_t>(stackPointer_) + 4U > top_) {
        return false;
    }

    std::uint32_t poppedValue = 0;
    if (!memory_->read32(stackPointer_, poppedValue) ||
        poppedValue < base_ || poppedValue > top_) {
        return false;
    }
    stackPointer_ = poppedValue;
    return true;
}

} // namespace wincompat::cpu
