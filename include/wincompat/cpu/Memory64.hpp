#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace wincompat::cpu {

struct MemoryPermissions64 {
    bool readable{true};
    bool writable{true};
    bool executable{false};
};

struct MemoryRegionInfo64 {
    std::uint64_t base{0U};
    std::uint64_t size{0U};
    MemoryPermissions64 permissions{};
};

// Sparse, bounded guest address space for x86-64. Host pointers are never
// exposed as guest addresses; each mapping owns its backing bytes.
class Memory64 {
public:
    explicit Memory64(std::size_t capacityBytes = 64U * 1024U * 1024U);

    Memory64(const Memory64&) = delete;
    Memory64& operator=(const Memory64&) = delete;

    [[nodiscard]] bool map(std::uint64_t base, std::uint64_t size,
                           MemoryPermissions64 permissions = {}) noexcept;
    // Finds and maps the first aligned free range in [minimumBase,
    // maximumAddressExclusive). The returned mapping is reserved atomically
    // with respect to this Memory64 instance; mappedBase is unchanged on failure.
    [[nodiscard]] bool mapFirstAvailable(
        std::uint64_t size, std::uint64_t alignment,
        std::uint64_t minimumBase, std::uint64_t maximumAddressExclusive,
        MemoryPermissions64 permissions, std::uint64_t& mappedBase) noexcept;
    // Unmap and protect currently require an exact whole-region range.
    [[nodiscard]] bool unmap(std::uint64_t base, std::uint64_t size) noexcept;
    [[nodiscard]] bool protect(std::uint64_t base, std::uint64_t size,
                               MemoryPermissions64 permissions) noexcept;

    [[nodiscard]] bool canRead(std::uint64_t address,
                               std::size_t length = 1U) const noexcept;
    [[nodiscard]] bool canWrite(std::uint64_t address,
                                std::size_t length = 1U) const noexcept;
    [[nodiscard]] bool canExecute(std::uint64_t address,
                                  std::size_t length = 1U) const noexcept;
    [[nodiscard]] bool queryRegion(
        std::uint64_t address, MemoryRegionInfo64& info) const noexcept;
    [[nodiscard]] bool queryAddressSpace(std::uint64_t address, MemoryRegionInfo64& info, bool& mapped) const noexcept;
    [[nodiscard]] bool readBytes(std::uint64_t address,
                                 std::span<std::uint8_t> destination) const noexcept;
    [[nodiscard]] bool writeBytes(std::uint64_t address,
                                  std::span<const std::uint8_t> source) noexcept;
    [[nodiscard]] bool read64(std::uint64_t address,
                              std::uint64_t& value) const noexcept;
    [[nodiscard]] bool write64(std::uint64_t address,
                               std::uint64_t value) noexcept;

    [[nodiscard]] std::size_t capacityBytes() const noexcept;
    [[nodiscard]] std::size_t mappedBytes() const noexcept;
    [[nodiscard]] std::size_t regionCount() const noexcept;

private:
    struct Region {
        std::uint64_t base{0U};
        std::vector<std::uint8_t> bytes;
        MemoryPermissions64 permissions{};
    };

    [[nodiscard]] const Region* findRegion(std::uint64_t address) const noexcept;
    [[nodiscard]] Region* findRegion(std::uint64_t address) noexcept;
    [[nodiscard]] bool checkRange(std::uint64_t address, std::size_t length,
                                  bool read, bool write,
                                  bool execute) const noexcept;

    std::size_t capacityBytes_;
    std::size_t mappedBytes_{0U};
    std::vector<Region> regions_;
};

} // namespace wincompat::cpu
