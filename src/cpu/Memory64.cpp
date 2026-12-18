#include "wincompat/cpu/Memory64.hpp"

#include <algorithm>
#include <iterator>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace wincompat::cpu {

Memory64::Memory64(std::size_t capacityBytes)
    : capacityBytes_(capacityBytes) {}

bool Memory64::map(std::uint64_t base, std::uint64_t size,
                   MemoryPermissions64 permissions) noexcept {
    if (size == 0U || size > std::numeric_limits<std::uint64_t>::max() - base ||
        size > static_cast<std::uint64_t>(capacityBytes_ - mappedBytes_)) {
        return false;
    }
    const auto end = base + size;
    const auto insertion = std::lower_bound(
        regions_.begin(), regions_.end(), base,
        [](const Region& region, std::uint64_t address) {
            return region.base < address;
        });
    if (insertion != regions_.begin()) {
        const auto& previous = *std::prev(insertion);
        const auto previousEnd = previous.base +
            static_cast<std::uint64_t>(previous.bytes.size());
        if (previousEnd > base) {
            return false;
        }
    }
    if (insertion != regions_.end() && insertion->base < end) {
        return false;
    }
    try {
        Region region{};
        region.base = base;
        region.bytes.resize(static_cast<std::size_t>(size), 0U);
        region.permissions = permissions;
        regions_.insert(insertion, std::move(region));
    } catch (const std::bad_alloc&) {
        return false;
    } catch (const std::length_error&) {
        return false;
    }
    mappedBytes_ += static_cast<std::size_t>(size);
    return true;
}

bool Memory64::mapFirstAvailable(
    std::uint64_t size, std::uint64_t alignment,
    std::uint64_t minimumBase, std::uint64_t maximumAddressExclusive,
    MemoryPermissions64 permissions, std::uint64_t& mappedBase) noexcept {
    if (size == 0U || alignment == 0U ||
        (alignment & (alignment - 1U)) != 0U ||
        minimumBase >= maximumAddressExclusive ||
        size > maximumAddressExclusive - minimumBase) {
        return false;
    }

    const auto alignUp = [alignment](std::uint64_t value,
                                     std::uint64_t& aligned) noexcept {
        const auto mask = alignment - 1U;
        if (value > std::numeric_limits<std::uint64_t>::max() - mask) {
            return false;
        }
        aligned = (value + mask) & ~mask;
        return true;
    };

    std::uint64_t candidate = 0U;
    if (!alignUp(minimumBase, candidate)) return false;

    while (candidate < maximumAddressExclusive &&
           size <= maximumAddressExclusive - candidate) {
        const auto candidateEnd = candidate + size;
        const Region* collision = nullptr;
        std::uint64_t collisionEnd = 0U;
        for (const auto& region : regions_) {
            const auto regionSize = static_cast<std::uint64_t>(region.bytes.size());
            const auto regionEnd = region.base + regionSize;
            if (candidate < regionEnd && region.base < candidateEnd &&
                (collision == nullptr || region.base < collision->base)) {
                collision = &region;
                collisionEnd = regionEnd;
            }
        }
        if (collision == nullptr) {
            if (!map(candidate, size, permissions)) return false;
            mappedBase = candidate;
            return true;
        }
        if (!alignUp(collisionEnd, candidate)) return false;
    }
    return false;
}

bool Memory64::unmap(std::uint64_t base, std::uint64_t size) noexcept {
    if (size == 0U) {
        return false;
    }
    const auto found = std::find_if(regions_.begin(), regions_.end(),
        [base, size](const Region& region) {
            return region.base == base &&
                static_cast<std::uint64_t>(region.bytes.size()) == size;
        });
    if (found == regions_.end()) {
        return false;
    }
    mappedBytes_ -= found->bytes.size();
    regions_.erase(found);
    return true;
}

bool Memory64::protect(std::uint64_t base, std::uint64_t size,
                       MemoryPermissions64 permissions) noexcept {
    if (size == 0U) {
        return false;
    }
    const auto found = std::find_if(regions_.begin(), regions_.end(),
        [base, size](const Region& region) {
            return region.base == base &&
                static_cast<std::uint64_t>(region.bytes.size()) == size;
        });
    if (found == regions_.end()) {
        return false;
    }
    found->permissions = permissions;
    return true;
}

const Memory64::Region* Memory64::findRegion(std::uint64_t address) const noexcept {
    const auto after = std::upper_bound(
        regions_.begin(), regions_.end(), address,
        [](std::uint64_t value, const Region& region) {
            return value < region.base;
        });
    if (after == regions_.begin()) {
        return nullptr;
    }
    const auto& candidate = *std::prev(after);
    return address - candidate.base < candidate.bytes.size()
        ? &candidate : nullptr;
}

Memory64::Region* Memory64::findRegion(std::uint64_t address) noexcept {
    const auto after = std::upper_bound(
        regions_.begin(), regions_.end(), address,
        [](std::uint64_t value, const Region& region) {
            return value < region.base;
        });
    if (after == regions_.begin()) {
        return nullptr;
    }
    auto& candidate = *std::prev(after);
    return address - candidate.base < candidate.bytes.size()
        ? &candidate : nullptr;
}

bool Memory64::checkRange(std::uint64_t address, std::size_t length,
                          bool read, bool write, bool execute) const noexcept {
    if (length == 0U ||
        static_cast<std::uint64_t>(length) >
            std::numeric_limits<std::uint64_t>::max() - address) {
        return false;
    }
    const auto end = address + static_cast<std::uint64_t>(length);
    auto cursor = address;
    while (cursor < end) {
        const auto* region = findRegion(cursor);
        if (region == nullptr ||
            (read && !region->permissions.readable) ||
            (write && !region->permissions.writable) ||
            (execute && !region->permissions.executable)) {
            return false;
        }
        const auto regionEnd = region->base +
            static_cast<std::uint64_t>(region->bytes.size());
        cursor = std::min(end, regionEnd);
    }
    return true;
}

bool Memory64::canRead(std::uint64_t address, std::size_t length) const noexcept {
    return checkRange(address, length, true, false, false);
}
bool Memory64::canWrite(std::uint64_t address, std::size_t length) const noexcept {
    return checkRange(address, length, false, true, false);
}
bool Memory64::canExecute(std::uint64_t address, std::size_t length) const noexcept {
    return checkRange(address, length, false, false, true);
}

bool Memory64::queryRegion(
    std::uint64_t address, MemoryRegionInfo64& info) const noexcept {
    const auto* region = findRegion(address);
    if (region == nullptr) return false;
    info.base = region->base;
    info.size = static_cast<std::uint64_t>(region->bytes.size());
    info.permissions = region->permissions;
    return true;
}

bool Memory64::queryAddressSpace(std::uint64_t address, MemoryRegionInfo64& info, bool& mapped) const noexcept {
    if (const auto* region=findRegion(address); region!=nullptr) {
        info.base=region->base; info.size=static_cast<std::uint64_t>(region->bytes.size());
        info.permissions=region->permissions; mapped=true; return true;
    }
    if(address==std::numeric_limits<std::uint64_t>::max()) return false;
    std::uint64_t lower=0U, upper=std::numeric_limits<std::uint64_t>::max();
    for(const auto& region:regions_) {
        const auto begin=region.base; const auto end=begin+static_cast<std::uint64_t>(region.bytes.size());
        if(end<=address && end>lower) lower=end;
        if(begin>address && begin<upper) upper=begin;
    }
    if(upper<=lower) return false;
    info.base=lower; info.size=upper-lower;
    info.permissions=MemoryPermissions64{false,false,false}; mapped=false; return info.size!=0U;
}

bool Memory64::readBytes(std::uint64_t address,
                         std::span<std::uint8_t> destination) const noexcept {
    if (destination.empty()) {
        return true;
    }
    if (!canRead(address, destination.size())) {
        return false;
    }
    std::size_t copied = 0U;
    while (copied < destination.size()) {
        const auto current = address + static_cast<std::uint64_t>(copied);
        const auto* region = findRegion(current);
        if (region == nullptr) {
            return false;
        }
        const auto offset = static_cast<std::size_t>(current - region->base);
        const auto count = std::min(destination.size() - copied,
                                    region->bytes.size() - offset);
        std::copy_n(region->bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                    count,
                    destination.begin() + static_cast<std::ptrdiff_t>(copied));
        copied += count;
    }
    return true;
}

bool Memory64::writeBytes(std::uint64_t address,
                          std::span<const std::uint8_t> source) noexcept {
    if (source.empty()) {
        return true;
    }
    if (!canWrite(address, source.size())) {
        return false;
    }
    std::size_t copied = 0U;
    while (copied < source.size()) {
        const auto current = address + static_cast<std::uint64_t>(copied);
        auto* region = findRegion(current);
        if (region == nullptr) {
            return false;
        }
        const auto offset = static_cast<std::size_t>(current - region->base);
        const auto count = std::min(source.size() - copied,
                                    region->bytes.size() - offset);
        std::copy_n(source.begin() + static_cast<std::ptrdiff_t>(copied),
                    count,
                    region->bytes.begin() + static_cast<std::ptrdiff_t>(offset));
        copied += count;
    }
    return true;
}

bool Memory64::read64(std::uint64_t address, std::uint64_t& value) const noexcept {
    std::uint8_t bytes[8]{};
    if (!readBytes(address, bytes)) {
        return false;
    }
    std::uint64_t result = 0U;
    for (unsigned i = 0U; i < 8U; ++i) {
        result |= static_cast<std::uint64_t>(bytes[i]) << (i * 8U);
    }
    value = result;
    return true;
}

bool Memory64::write64(std::uint64_t address, std::uint64_t value) noexcept {
    std::uint8_t bytes[8]{};
    for (unsigned i = 0U; i < 8U; ++i) {
        bytes[i] = static_cast<std::uint8_t>(value >> (i * 8U));
    }
    return writeBytes(address, bytes);
}

std::size_t Memory64::capacityBytes() const noexcept { return capacityBytes_; }
std::size_t Memory64::mappedBytes() const noexcept { return mappedBytes_; }
std::size_t Memory64::regionCount() const noexcept { return regions_.size(); }

} // namespace wincompat::cpu
