#pragma once
#include "wincompat/cpu/Memory32.hpp"
#include "wincompat/runtime/Win32Api.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace wincompat::runtime {
inline constexpr std::uint32_t kMemCommit=0x1000U;
inline constexpr std::uint32_t kMemReserve=0x2000U;
inline constexpr std::uint32_t kMemDecommit=0x4000U;
inline constexpr std::uint32_t kMemRelease=0x8000U;
inline constexpr std::uint32_t kPageNoAccess=0x01U;
inline constexpr std::uint32_t kPageReadOnly=0x02U;
inline constexpr std::uint32_t kPageReadWrite=0x04U;
inline constexpr std::uint32_t kPageExecute=0x10U;
inline constexpr std::uint32_t kPageExecuteRead=0x20U;
inline constexpr std::uint32_t kPageExecuteReadWrite=0x40U;
inline constexpr std::uint32_t kHeapNoSerialize=0x01U;
inline constexpr std::uint32_t kHeapZeroMemory=0x08U;
inline constexpr std::size_t kMemoryWin32ApiCount=10U;
inline constexpr std::uint32_t kMemoryErrorNoAccess=998U;

struct GuestMemoryInformation32 {
    std::uint32_t baseAddress{0U};
    std::uint32_t allocationBase{0U};
    std::uint32_t regionSize{0U};
    std::uint32_t allocationProtection{0U};
    std::uint32_t state{0U};
    std::uint32_t protection{0U};
    std::uint32_t type{0U};
};

class GuestMemoryManager {
public:
    explicit GuestMemoryManager(
        cpu::Memory32& memory,
        std::uint32_t allocationBase=0x10000000U,
        std::uint32_t processHeapAddress=0x7FFDB000U) noexcept;

    ~GuestMemoryManager();

    GuestMemoryManager(const GuestMemoryManager&) = delete;
    GuestMemoryManager& operator=(const GuestMemoryManager&) = delete;
    GuestMemoryManager(GuestMemoryManager&&) = delete;
    GuestMemoryManager& operator=(GuestMemoryManager&&) = delete;

    [[nodiscard]] bool virtualAlloc(std::uint32_t requestedAddress,
        std::uint32_t size, std::uint32_t allocationType,
        std::uint32_t protection, std::uint32_t& allocatedAddress) noexcept;
    [[nodiscard]] bool virtualFree(std::uint32_t address, std::uint32_t size,
        std::uint32_t freeType) noexcept;
    [[nodiscard]] bool virtualProtect(std::uint32_t address, std::uint32_t size,
        std::uint32_t protection, std::uint32_t oldProtectionAddress) noexcept;
    [[nodiscard]] std::uint32_t processHeapHandle() const noexcept;
    [[nodiscard]] bool processHeapReady() const noexcept;
    [[nodiscard]] bool heapAlloc(std::uint32_t heapHandle, std::uint32_t flags,
        std::uint32_t size, std::uint32_t& allocatedAddress) noexcept;
    [[nodiscard]] bool heapReAlloc(std::uint32_t heapHandle,
        std::uint32_t flags, std::uint32_t address, std::uint32_t size,
        std::uint32_t& reallocatedAddress) noexcept;
    [[nodiscard]] std::uint32_t heapSize(std::uint32_t heapHandle,
        std::uint32_t flags, std::uint32_t address) const noexcept;
    [[nodiscard]] bool heapValidate(std::uint32_t heapHandle,
        std::uint32_t flags, std::uint32_t address) const noexcept;
    [[nodiscard]] bool heapFree(std::uint32_t heapHandle, std::uint32_t flags,
        std::uint32_t address) noexcept;
    [[nodiscard]] std::size_t allocationCount() const noexcept;
    [[nodiscard]] bool queryMemoryInformation(
        std::uint32_t address, GuestMemoryInformation32& information) const noexcept;
private:
    enum class Kind { virtualMemory, processHeap };
    struct Allocation {
        std::uint32_t base{0U};
        std::uint32_t size{0U};
        Kind kind{Kind::virtualMemory};
        bool committed{false};
        std::uint32_t allocationProtection{kPageReadWrite};
    };
    [[nodiscard]] static bool roundToPage(std::uint32_t size,
        std::uint32_t& rounded) noexcept;
    [[nodiscard]] static bool translateProtection(std::uint32_t protection,
        cpu::MemoryPermissions& permissions) noexcept;
    [[nodiscard]] Allocation* findAllocation(std::uint32_t base,
        Kind kind) noexcept;
    [[nodiscard]] const Allocation* findAllocation(std::uint32_t base,
        Kind kind) const noexcept;
    [[nodiscard]] bool allocateNew(std::uint32_t size,
        cpu::MemoryPermissions permissions, Kind kind, bool committed,
        std::uint32_t allocationProtection,
        std::uint32_t& base) noexcept;
    cpu::Memory32* memory_{nullptr};
    std::uint32_t nextAddress_{0x10000000U};
    std::uint32_t processHeapAddress_{0U};
    bool processHeapMapped_{false};
    std::vector<Allocation> allocations_;
};

[[nodiscard]] Win32ApiInstallResult registerMemoryWin32Apis(
    ApiRegistry& registry, GuestApiDispatcher& dispatcher,
    cpu::Memory32& memory, Win32ApiEnvironment& environment,
    GuestMemoryManager& memoryManager, std::uint32_t thunkBase);
} // namespace wincompat::runtime
