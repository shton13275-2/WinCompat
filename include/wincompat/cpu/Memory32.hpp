#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace wincompat::cpu {

struct MemoryPermissions {
    bool readable{true};
    bool writable{true};
    bool executable{false};
};

struct MemoryRegionInfo32 {
    std::uint32_t base{0U};
    std::uint32_t size{0U};
    MemoryPermissions permissions{};
};

class Memory32 {
public:
    explicit Memory32(std::size_t capacityBytes = 16U * 1024U * 1024U);

    Memory32(const Memory32&) = delete;
    Memory32& operator=(const Memory32&) = delete;
    Memory32(Memory32&&) = delete;
    Memory32& operator=(Memory32&&) = delete;

    [[nodiscard]] bool map(std::uint32_t base,
                           std::uint32_t size,
                           MemoryPermissions permissions = {}) noexcept;
    [[nodiscard]] bool unmap(std::uint32_t base,
                             std::uint32_t size) noexcept;
    [[nodiscard]] bool protect(std::uint32_t base,
                               std::uint32_t size,
                               MemoryPermissions permissions) noexcept;
    [[nodiscard]] bool canExecute(std::uint32_t address,
                                  std::size_t length = 1U) const noexcept;
    [[nodiscard]] bool canRead(std::uint32_t address,
                               std::size_t length = 1U) const noexcept;
    [[nodiscard]] bool canWrite(std::uint32_t address,
                                std::size_t length = 1U) const noexcept;
    [[nodiscard]] bool permissionsAt(std::uint32_t address,
                                     MemoryPermissions& permissions) const noexcept;
    [[nodiscard]] bool queryRegion(
        std::uint32_t address, MemoryRegionInfo32& info) const noexcept;
    [[nodiscard]] bool queryAddressSpace(std::uint32_t address, MemoryRegionInfo32& info, bool& mapped) const noexcept;
    [[nodiscard]] bool readBytes(std::uint32_t address,
                                 std::span<std::uint8_t> destination) const noexcept;
    [[nodiscard]] bool readExecutableBytes(
        std::uint32_t address,
        std::span<std::uint8_t> destination) const noexcept;
    [[nodiscard]] bool writeBytes(std::uint32_t address,
                                  std::span<const std::uint8_t> source) noexcept;
    [[nodiscard]] bool read8(std::uint32_t address,
                             std::uint8_t& value) const noexcept;
    [[nodiscard]] bool write8(std::uint32_t address,
                              std::uint8_t value) noexcept;
    [[nodiscard]] bool read32(std::uint32_t address,
                              std::uint32_t& value) const noexcept;
    [[nodiscard]] bool write32(std::uint32_t address,
                               std::uint32_t value) noexcept;

    [[nodiscard]] std::size_t capacityBytes() const noexcept;
    [[nodiscard]] std::size_t mappedBytes() const noexcept;
    [[nodiscard]] std::size_t regionCount() const noexcept;

private:
    struct Region {
        std::uint32_t base{0};
        std::vector<std::uint8_t> bytes;
        MemoryPermissions permissions{};
    };

    [[nodiscard]] const Region* findRegion(
        std::uint32_t address, std::size_t length) const noexcept;
    [[nodiscard]] Region* findRegion(
        std::uint32_t address, std::size_t length) noexcept;

    std::size_t capacityBytes_;
    std::size_t mappedBytes_{0};
    std::vector<Region> regions_;
};

class Stack32 {
public:
    Stack32(Memory32& memory,
            std::uint32_t base,
            std::uint32_t size) noexcept;

    Stack32(const Stack32&) = delete;
    Stack32& operator=(const Stack32&) = delete;
    Stack32(Stack32&&) = delete;
    Stack32& operator=(Stack32&&) = delete;

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] bool usesMemory(const Memory32& memory) const noexcept;
    [[nodiscard]] std::uint32_t stackPointer() const noexcept;
    [[nodiscard]] std::uint32_t base() const noexcept;
    [[nodiscard]] std::uint32_t top() const noexcept;
    [[nodiscard]] bool setStackPointer(std::uint32_t value) noexcept;
    [[nodiscard]] bool push32(std::uint32_t value) noexcept;
    [[nodiscard]] bool pop32(std::uint32_t& value) noexcept;
    [[nodiscard]] bool pop32ToStackPointer() noexcept;

private:
    Memory32* memory_{nullptr};
    std::uint32_t base_{0};
    std::uint32_t top_{0};
    std::uint32_t stackPointer_{0};
};

} // namespace wincompat::cpu
