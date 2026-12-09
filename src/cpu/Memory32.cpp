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
    if (size == 0U ||
        (!permissions.readable && !permissions.writable &&
         !permissions.executable) ||
        mappedBytes_ > capacityBytes_) {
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
    const auto found = std::find_if(
        regions_.begin(), regions_.end(),
        [base, size](const Region& region) {
            return region.base == base && region.bytes.size() == size;
        });
    if (found == regions_.end()) {
        return false;
    }

    mappedBytes_ -= found->bytes.size();
    regions_.erase(found);
    return true;
}

bool Memory32::protect(std::uint32_t base,
                       std::uint32_t size,
                       MemoryPermissions permissions) noexcept {
    if (size == 0U) {
        return false;
    }
    const auto found = std::find_if(
        regions_.begin(), regions_.end(),
        [base, size](const Region& region) {
            return region.base == base && region.bytes.size() == size;
        });
    if (found == regions_.end()) {
        return false;
    }

    found->permissions = permissions;
    return true;
}

bool Memory32::canExecute(std::uint32_t address,
                          std::size_t length) const noexcept {
    const auto* region = findRegion(address, length);
    return region != nullptr && region->permissions.executable;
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
    const auto* region = findRegion(address, destination.size());
    if (region == nullptr || !region->permissions.readable) {
        return false;
    }

    const auto offset = static_cast<std::size_t>(address - region->base);
    std::copy_n(region->bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                destination.size(), destination.begin());
    return true;
}

bool Memory32::readExecutableBytes(
    std::uint32_t address,
    std::span<std::uint8_t> destination) const noexcept {
    if (destination.empty()) {
        return true;
    }
    const auto* region = findRegion(address, destination.size());
    if (region == nullptr || !region->permissions.executable) {
        return false;
    }

    const auto offset = static_cast<std::size_t>(address - region->base);
    std::copy_n(region->bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                destination.size(), destination.begin());
    return true;
}

bool Memory32::writeBytes(
    std::uint32_t address,
    std::span<const std::uint8_t> source) noexcept {
    if (source.empty()) {
        return true;
    }
    auto* region = findRegion(address, source.size());
    if (region == nullptr || !region->permissions.writable) {
        return false;
    }

    const auto offset = static_cast<std::size_t>(address - region->base);
    std::copy(source.begin(), source.end(),
              region->bytes.begin() + static_cast<std::ptrdiff_t>(offset));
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
