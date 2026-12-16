#pragma once

#include "wincompat/cpu/Memory64.hpp"
#include "wincompat/runtime/Win32Api64.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace wincompat::runtime {

inline constexpr std::size_t kMemoryWin32Api64Count = 9U;

inline constexpr std::uint32_t kMemCommit64 = 0x1000U;
inline constexpr std::uint32_t kMemReserve64 = 0x2000U;
inline constexpr std::uint32_t kMemDecommit64 = 0x4000U;
inline constexpr std::uint32_t kMemRelease64 = 0x8000U;
inline constexpr std::uint32_t kPageNoAccess64 = 0x01U;
inline constexpr std::uint32_t kPageReadOnly64 = 0x02U;
inline constexpr std::uint32_t kPageReadWrite64 = 0x04U;
inline constexpr std::uint32_t kPageExecute64 = 0x10U;
inline constexpr std::uint32_t kPageExecuteRead64 = 0x20U;
inline constexpr std::uint32_t kPageExecuteReadWrite64 = 0x40U;

struct GuestMemoryInformation64 {
    std::uint64_t baseAddress{0U};
    std::uint64_t allocationBase{0U};
    std::uint64_t regionSize{0U};
    std::uint32_t allocationProtection{0U};
    std::uint32_t state{0U};
    std::uint32_t protection{0U};
    std::uint32_t type{0U};
};

class GuestMemoryManager64 {
public:
    explicit GuestMemoryManager64(cpu::Memory64& memory) noexcept;
    ~GuestMemoryManager64();

    GuestMemoryManager64(const GuestMemoryManager64&) = delete;
    GuestMemoryManager64& operator=(const GuestMemoryManager64&) = delete;

    [[nodiscard]] bool initialize(std::uint32_t& error) noexcept;
    [[nodiscard]] bool release(std::string& error) noexcept;
    [[nodiscard]] std::uint64_t processHeapHandle() const noexcept;
    [[nodiscard]] bool queryAllocationInformation(
        std::uint64_t address,
        GuestMemoryInformation64& information) const noexcept;

    [[nodiscard]] bool virtualAlloc(
        std::uint64_t requestedAddress, std::uint64_t size,
        std::uint32_t allocationType, std::uint32_t protection,
        std::uint64_t& allocatedAddress, std::uint32_t& error) noexcept;
    [[nodiscard]] bool virtualFree(
        std::uint64_t address, std::uint64_t size,
        std::uint32_t freeType, std::uint32_t& error) noexcept;
    [[nodiscard]] bool virtualProtect(
        std::uint64_t address, std::uint64_t size,
        std::uint32_t protection, std::uint64_t oldProtectionAddress,
        std::uint32_t& error) noexcept;

    [[nodiscard]] bool heapAlloc(
        std::uint64_t heap, std::uint32_t flags, std::uint64_t size,
        std::uint64_t& address, std::uint32_t& error) noexcept;
    [[nodiscard]] bool heapReAlloc(
        std::uint64_t heap, std::uint32_t flags, std::uint64_t address,
        std::uint64_t size, std::uint64_t& reallocatedAddress,
        std::uint32_t& error) noexcept;
    [[nodiscard]] std::uint64_t heapSize(
        std::uint64_t heap, std::uint32_t flags, std::uint64_t address,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] bool heapValidate(
        std::uint64_t heap, std::uint32_t flags, std::uint64_t address,
        std::uint32_t& error) const noexcept;
    [[nodiscard]] bool heapFree(
        std::uint64_t heap, std::uint32_t flags, std::uint64_t address,
        std::uint32_t& error) noexcept;

private:
    enum class AllocationKind : std::uint8_t { virtualMemory, processHeap };
    struct Allocation {
        std::uint64_t base{0U};
        std::uint64_t mappedSize{0U};
        std::uint64_t requestedSize{0U};
        AllocationKind kind{AllocationKind::virtualMemory};
        bool committed{false};
        std::uint32_t allocationProtection{kPageReadWrite64};
        std::uint32_t protection{kPageReadWrite64};
    };

    [[nodiscard]] static bool roundToPage(
        std::uint64_t size, std::uint64_t& rounded) noexcept;
    [[nodiscard]] static bool translateProtection(
        std::uint32_t protection,
        cpu::MemoryPermissions64& permissions) noexcept;
    [[nodiscard]] static std::uint32_t guestProtection(
        cpu::MemoryPermissions64 permissions) noexcept;
    [[nodiscard]] Allocation* findAllocation(
        std::uint64_t base, AllocationKind kind) noexcept;
    [[nodiscard]] const Allocation* findAllocation(
        std::uint64_t base, AllocationKind kind) const noexcept;
    [[nodiscard]] bool allocate(
        std::uint64_t requestedAddress, std::uint64_t requestedSize,
        std::uint64_t mappedSize, AllocationKind kind,
        bool committed, std::uint32_t protection,
        std::uint64_t& address, std::uint32_t& error) noexcept;

    cpu::Memory64* memory_{nullptr};
    std::uint64_t processHeapHandle_{0U};
    std::vector<Allocation> allocations_;
};

[[nodiscard]] Win32ApiInstallResult64 registerMemoryWin32Apis64(
    ApiRegistry& registry,
    GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory,
    Win32ApiEnvironment64& environment,
    GuestMemoryManager64& manager,
    std::uint64_t thunkBase);

} // namespace wincompat::runtime
