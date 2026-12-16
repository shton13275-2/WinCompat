#include "wincompat/runtime/Win32MemoryApi64.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <span>
#include <string>

namespace wincompat::runtime {
namespace {

using cpu::CpuState64;
using cpu::Memory64;
using cpu::Register64;

constexpr std::uint64_t kThunkStride = 16U;
constexpr std::uint64_t kThunkBytes =
    static_cast<std::uint64_t>(kMemoryWin32Api64Count) * kThunkStride;
constexpr std::uint64_t kPageSize = 0x1000U;
constexpr std::uint64_t kAllocationGranularity = 0x10000U;
constexpr std::uint64_t kMaximumUserAddress = 0x00007FFFFFFFFFFFULL;
constexpr std::uint64_t kAllocationMinimum = 0x0000000100000000ULL;
constexpr std::uint32_t kHeapNoSerialize = 0x01U;
constexpr std::uint32_t kHeapZeroMemory = 0x08U;
constexpr std::uint32_t kHeapAllowedFlags = kHeapNoSerialize | kHeapZeroMemory;
constexpr std::uint32_t kErrorInvalidHandle = 6U;
constexpr std::uint32_t kErrorNotEnoughMemory = 8U;
constexpr std::uint32_t kErrorInvalidParameter = 87U;

std::uint64_t argument(const CpuState64& state, std::size_t index) noexcept {
    constexpr std::array<Register64, 4U> registers{
        Register64::rcx, Register64::rdx, Register64::r8, Register64::r9
    };
    return index < registers.size()
        ? state.registers[cpu::registerIndex(registers[index])] : 0U;
}

void setReturnValue(CpuState64& state, std::uint64_t value) noexcept {
    state.registers[cpu::registerIndex(Register64::rax)] = value;
}

bool write32(Memory64& memory, std::uint64_t address,
             std::uint32_t value) noexcept {
    const std::array<std::uint8_t, 4U> bytes{
        static_cast<std::uint8_t>(value),
        static_cast<std::uint8_t>(value >> 8U),
        static_cast<std::uint8_t>(value >> 16U),
        static_cast<std::uint8_t>(value >> 24U)};
    return memory.writeBytes(address, bytes);
}

bool zeroRange(Memory64& memory, std::uint64_t address,
               std::uint64_t size) noexcept {
    std::array<std::uint8_t, static_cast<std::size_t>(kPageSize)> zeros{};
    for (std::uint64_t offset = 0U; offset < size;) {
        const auto count = static_cast<std::size_t>(
            std::min<std::uint64_t>(zeros.size(), size - offset));
        if (!memory.writeBytes(address + offset,
                std::span<const std::uint8_t>(zeros.data(), count))) {
            return false;
        }
        offset += count;
    }
    return true;
}

struct ApiDefinition {
    const char* name;
    GuestApiHandler64 handler;
};

} // namespace

GuestMemoryManager64::GuestMemoryManager64(cpu::Memory64& memory) noexcept
    : memory_(&memory) {}

GuestMemoryManager64::~GuestMemoryManager64() {
    try {
        std::string ignored;
        static_cast<void>(release(ignored));
    } catch (...) {}
}

bool GuestMemoryManager64::initialize(std::uint32_t& error) noexcept {
    error = 0U;
    if (memory_ == nullptr) {
        error = kErrorInvalidParameter;
        return false;
    }
    if (processHeapHandle_ != 0U) return true;
    if (!memory_->mapFirstAvailable(
            kPageSize, kPageSize, kAllocationMinimum,
            kMaximumUserAddress + 1U,
            cpu::MemoryPermissions64{true, true, false},
            processHeapHandle_)) {
        error = kErrorNotEnoughMemory;
        return false;
    }
    return true;
}

bool GuestMemoryManager64::release(std::string& error) noexcept {
    error.clear();
    if (memory_ == nullptr) return true;

    while (!allocations_.empty()) {
        const auto allocation = allocations_.back();
        if (!memory_->unmap(allocation.base, allocation.mappedSize)) {
            try { error = "Could not release a guest virtual-memory allocation"; }
            catch (...) {}
            return false;
        }
        allocations_.pop_back();
    }
    if (processHeapHandle_ != 0U) {
        if (!memory_->unmap(processHeapHandle_, kPageSize)) {
            try { error = "Could not release the guest process-heap anchor"; }
            catch (...) {}
            return false;
        }
        processHeapHandle_ = 0U;
    }
    return true;
}

std::uint64_t GuestMemoryManager64::processHeapHandle() const noexcept {
    return processHeapHandle_;
}

bool GuestMemoryManager64::queryAllocationInformation(
    std::uint64_t address,
    GuestMemoryInformation64& information) const noexcept {
    for (const auto& allocation : allocations_) {
        if (address < allocation.base ||
            address - allocation.base >= allocation.mappedSize) {
            continue;
        }
        information.baseAddress = allocation.base;
        information.allocationBase = allocation.base;
        information.regionSize = allocation.mappedSize;
        information.allocationProtection = allocation.allocationProtection;
        information.state = allocation.committed ? kMemCommit64 : kMemReserve64;
        information.protection = allocation.committed ? allocation.protection : 0U;
        information.type = 0x20000U; // MEM_PRIVATE
        return true;
    }
    return false;
}

bool GuestMemoryManager64::roundToPage(
    std::uint64_t size, std::uint64_t& rounded) noexcept {
    rounded = 0U;
    if (size == 0U || size > std::numeric_limits<std::uint64_t>::max() -
            (kPageSize - 1U)) {
        return false;
    }
    rounded = (size + kPageSize - 1U) & ~(kPageSize - 1U);
    return rounded != 0U;
}

bool GuestMemoryManager64::translateProtection(
    std::uint32_t protection,
    cpu::MemoryPermissions64& permissions) noexcept {
    switch (protection) {
    case kPageNoAccess64:
        permissions = {false, false, false};
        return true;
    case kPageReadOnly64:
        permissions = {true, false, false};
        return true;
    case kPageReadWrite64:
        permissions = {true, true, false};
        return true;
    case kPageExecute64:
        permissions = {false, false, true};
        return true;
    case kPageExecuteRead64:
        permissions = {true, false, true};
        return true;
    case kPageExecuteReadWrite64:
        permissions = {true, true, true};
        return true;
    default:
        return false;
    }
}

std::uint32_t GuestMemoryManager64::guestProtection(
    cpu::MemoryPermissions64 permissions) noexcept {
    if (permissions.executable) {
        if (permissions.writable) return kPageExecuteReadWrite64;
        return permissions.readable ? kPageExecuteRead64 : kPageExecute64;
    }
    if (permissions.writable) return kPageReadWrite64;
    return permissions.readable ? kPageReadOnly64 : kPageNoAccess64;
}

GuestMemoryManager64::Allocation* GuestMemoryManager64::findAllocation(
    std::uint64_t base, AllocationKind kind) noexcept {
    for (auto& allocation : allocations_) {
        if (allocation.base == base && allocation.kind == kind) return &allocation;
    }
    return nullptr;
}

const GuestMemoryManager64::Allocation* GuestMemoryManager64::findAllocation(
    std::uint64_t base, AllocationKind kind) const noexcept {
    for (const auto& allocation : allocations_) {
        if (allocation.base == base && allocation.kind == kind) return &allocation;
    }
    return nullptr;
}

bool GuestMemoryManager64::allocate(
    std::uint64_t requestedAddress, std::uint64_t requestedSize,
    std::uint64_t mappedSize, AllocationKind kind,
    bool committed, std::uint32_t protection,
    std::uint64_t& address, std::uint32_t& error) noexcept {
    address = 0U;
    error = kErrorNotEnoughMemory;
    if (memory_ == nullptr || mappedSize == 0U ||
        mappedSize > static_cast<std::uint64_t>(
            std::numeric_limits<std::size_t>::max())) {
        error = kErrorInvalidParameter;
        return false;
    }

    cpu::MemoryPermissions64 permissions{};
    if (committed) {
        if (!translateProtection(protection, permissions)) {
            error = kErrorInvalidParameter;
            return false;
        }
    }

    std::uint64_t base = requestedAddress;
    const bool mapped = requestedAddress != 0U
        ? memory_->map(base, mappedSize, permissions)
        : memory_->mapFirstAvailable(
            mappedSize, kAllocationGranularity, kAllocationMinimum,
            kMaximumUserAddress + 1U, permissions, base);
    if (!mapped) return false;

    try {
        allocations_.push_back(Allocation{
            base, mappedSize, requestedSize, kind, committed,
            protection, committed ? protection : kPageNoAccess64});
    } catch (...) {
        static_cast<void>(memory_->unmap(base, mappedSize));
        return false;
    }
    address = base;
    error = 0U;
    return true;
}

bool GuestMemoryManager64::virtualAlloc(
    std::uint64_t requestedAddress, std::uint64_t size,
    std::uint32_t allocationType, std::uint32_t protection,
    std::uint64_t& allocatedAddress, std::uint32_t& error) noexcept {
    allocatedAddress = 0U;
    error = kErrorInvalidParameter;
    std::uint64_t roundedSize = 0U;
    cpu::MemoryPermissions64 permissions{};
    if (!roundToPage(size, roundedSize) || allocationType == 0U ||
        (allocationType & ~(kMemCommit64 | kMemReserve64)) != 0U ||
        !translateProtection(protection, permissions)) {
        return false;
    }

    const bool reserve = (allocationType & kMemReserve64) != 0U;
    const bool commit = (allocationType & kMemCommit64) != 0U;
    if (!reserve && !commit) return false;
    if (requestedAddress != 0U &&
        (requestedAddress > kMaximumUserAddress ||
         roundedSize > kMaximumUserAddress + 1U - requestedAddress)) {
        return false;
    }

    if (reserve || requestedAddress == 0U) {
        if (reserve && requestedAddress != 0U &&
            requestedAddress % kAllocationGranularity != 0U) {
            return false;
        }
        return allocate(
            requestedAddress, size, roundedSize,
            AllocationKind::virtualMemory, commit, protection,
            allocatedAddress, error);
    }

    auto* allocation = findAllocation(
        requestedAddress, AllocationKind::virtualMemory);
    if (allocation == nullptr || allocation->mappedSize != roundedSize) return false;
    if (!allocation->committed) {
        if (memory_ == nullptr || !memory_->protect(
                allocation->base, allocation->mappedSize, permissions)) {
            error = kErrorInvalidParameter;
            return false;
        }
        allocation->committed = true;
        allocation->protection = protection;
    }
    allocatedAddress = allocation->base;
    error = 0U;
    return true;
}

bool GuestMemoryManager64::virtualFree(
    std::uint64_t address, std::uint64_t size,
    std::uint32_t freeType, std::uint32_t& error) noexcept {
    error = kErrorInvalidParameter;
    if (memory_ == nullptr || address == 0U) return false;
    auto* allocation = findAllocation(address, AllocationKind::virtualMemory);
    if (allocation == nullptr) return false;

    if (freeType == kMemRelease64) {
        if (size != 0U) return false;
        const auto mappedSize = allocation->mappedSize;
        if (!memory_->unmap(address, mappedSize)) {
            error = kWin32ErrorNoAccess64;
            return false;
        }
        allocations_.erase(std::remove_if(
            allocations_.begin(), allocations_.end(), [address](const Allocation& item) {
                return item.base == address &&
                    item.kind == AllocationKind::virtualMemory;
            }), allocations_.end());
        error = 0U;
        return true;
    }

    if (freeType != kMemDecommit64) return false;
    std::uint64_t roundedSize = 0U;
    if (!roundToPage(size, roundedSize) || roundedSize != allocation->mappedSize) {
        return false;
    }
    if (allocation->committed) {
        cpu::MemoryRegionInfo64 region{};
        if (!memory_->queryRegion(address, region) ||
            !memory_->protect(address, allocation->mappedSize,
                cpu::MemoryPermissions64{true, true, false})) {
            error = kWin32ErrorNoAccess64;
            return false;
        }
        if (!zeroRange(*memory_, address, allocation->mappedSize)) {
            static_cast<void>(memory_->protect(
                address, allocation->mappedSize, region.permissions));
            error = kWin32ErrorNoAccess64;
            return false;
        }
        if (!memory_->protect(address, allocation->mappedSize,
                cpu::MemoryPermissions64{false, false, false})) {
            static_cast<void>(memory_->protect(
                address, allocation->mappedSize, region.permissions));
            error = kWin32ErrorNoAccess64;
            return false;
        }
    }
    allocation->committed = false;
    allocation->protection = kPageNoAccess64;
    error = 0U;
    return true;
}

bool GuestMemoryManager64::virtualProtect(
    std::uint64_t address, std::uint64_t size,
    std::uint32_t protection, std::uint64_t oldProtectionAddress,
    std::uint32_t& error) noexcept {
    error = kErrorInvalidParameter;
    std::uint64_t roundedSize = 0U;
    cpu::MemoryPermissions64 newPermissions{};
    if (memory_ == nullptr || address == 0U || oldProtectionAddress == 0U ||
        !roundToPage(size, roundedSize) ||
        !translateProtection(protection, newPermissions)) {
        return false;
    }
    auto* allocation = findAllocation(address, AllocationKind::virtualMemory);
    if (allocation == nullptr) {
        allocation = findAllocation(address, AllocationKind::processHeap);
    }
    if (allocation == nullptr || !allocation->committed ||
        allocation->mappedSize != roundedSize) {
        return false;
    }
    if (!memory_->canWrite(oldProtectionAddress, sizeof(std::uint32_t))) {
        error = kWin32ErrorNoAccess64;
        return false;
    }
    cpu::MemoryRegionInfo64 region{};
    if (!memory_->queryRegion(address, region)) {
        error = kWin32ErrorNoAccess64;
        return false;
    }
    const auto previousProtection = guestProtection(region.permissions);
    if (!write32(*memory_, oldProtectionAddress, previousProtection)) {
        error = kWin32ErrorNoAccess64;
        return false;
    }
    if (!memory_->protect(address, roundedSize, newPermissions)) {
        error = kWin32ErrorNoAccess64;
        return false;
    }
    allocation->protection = protection;
    error = 0U;
    return true;
}

bool GuestMemoryManager64::heapAlloc(
    std::uint64_t heap, std::uint32_t flags, std::uint64_t size,
    std::uint64_t& address, std::uint32_t& error) noexcept {
    address = 0U;
    error = kErrorInvalidHandle;
    if (heap == 0U || heap != processHeapHandle_) return false;
    error = kErrorInvalidParameter;
    if ((flags & ~kHeapAllowedFlags) != 0U) return false;
    std::uint64_t roundedSize = kPageSize;
    if (size != 0U && !roundToPage(size, roundedSize)) return false;
    return allocate(0U, size, roundedSize, AllocationKind::processHeap,
                    true, kPageReadWrite64, address, error);
}

bool GuestMemoryManager64::heapReAlloc(
    std::uint64_t heap, std::uint32_t flags, std::uint64_t address,
    std::uint64_t size, std::uint64_t& reallocatedAddress,
    std::uint32_t& error) noexcept {
    reallocatedAddress = 0U;
    error = kErrorInvalidHandle;
    if (heap == 0U || heap != processHeapHandle_) return false;
    error = kErrorInvalidParameter;
    if ((flags & ~kHeapAllowedFlags) != 0U || address == 0U) return false;
    auto* original = findAllocation(address, AllocationKind::processHeap);
    std::uint64_t roundedSize = kPageSize;
    if (original == nullptr ||
        (size != 0U && !roundToPage(size, roundedSize))) return false;

    const auto oldMappedSize = original->mappedSize;
    const auto oldRequestedSize = original->requestedSize;
    if (roundedSize <= oldMappedSize) {
        if ((flags & kHeapZeroMemory) != 0U && size > oldRequestedSize) {
            const auto zeroLength = size - oldRequestedSize;
            if (zeroLength > static_cast<std::uint64_t>(
                    std::numeric_limits<std::size_t>::max())) {
                error = kErrorNotEnoughMemory;
                return false;
            }
            try {
                std::vector<std::uint8_t> zeros(
                    static_cast<std::size_t>(zeroLength), 0U);
                if (!memory_->writeBytes(address + oldRequestedSize, zeros)) {
                    error = kWin32ErrorNoAccess64;
                    return false;
                }
            } catch (...) {
                error = kErrorNotEnoughMemory;
                return false;
            }
        }
        original->requestedSize = size;
        reallocatedAddress = address;
        error = 0U;
        return true;
    }

    const auto preservedSize = std::min(oldRequestedSize, size);
    if (preservedSize > static_cast<std::uint64_t>(
            std::numeric_limits<std::size_t>::max())) {
        error = kErrorNotEnoughMemory;
        return false;
    }
    std::vector<std::uint8_t> preserved;
    try {
        preserved.resize(static_cast<std::size_t>(preservedSize));
    } catch (...) {
        error = kErrorNotEnoughMemory;
        return false;
    }
    if (!memory_->readBytes(address, preserved)) {
        error = kWin32ErrorNoAccess64;
        return false;
    }

    std::uint64_t newAddress = 0U;
    if (!allocate(0U, size, roundedSize, AllocationKind::processHeap,
                  true, kPageReadWrite64, newAddress, error)) {
        return false;
    }
    const auto discardNew = [&]() {
        static_cast<void>(memory_->unmap(newAddress, roundedSize));
        allocations_.erase(std::remove_if(
            allocations_.begin(), allocations_.end(), [newAddress](const Allocation& item) {
                return item.base == newAddress &&
                    item.kind == AllocationKind::processHeap;
            }), allocations_.end());
    };
    if (!memory_->writeBytes(newAddress, preserved) ||
        !memory_->unmap(address, oldMappedSize)) {
        discardNew();
        error = kWin32ErrorNoAccess64;
        return false;
    }
    allocations_.erase(std::remove_if(
        allocations_.begin(), allocations_.end(), [address](const Allocation& item) {
            return item.base == address &&
                item.kind == AllocationKind::processHeap;
        }), allocations_.end());
    reallocatedAddress = newAddress;
    error = 0U;
    return true;
}

std::uint64_t GuestMemoryManager64::heapSize(
    std::uint64_t heap, std::uint32_t flags, std::uint64_t address,
    std::uint32_t& error) const noexcept {
    error = kErrorInvalidHandle;
    if (heap == 0U || heap != processHeapHandle_) {
        return std::numeric_limits<std::uint64_t>::max();
    }
    error = kErrorInvalidParameter;
    if ((flags & ~kHeapNoSerialize) != 0U || address == 0U) {
        return std::numeric_limits<std::uint64_t>::max();
    }
    const auto* allocation = findAllocation(address, AllocationKind::processHeap);
    if (allocation == nullptr) return std::numeric_limits<std::uint64_t>::max();
    error = 0U;
    return allocation->mappedSize;
}

bool GuestMemoryManager64::heapValidate(
    std::uint64_t heap, std::uint32_t flags, std::uint64_t address,
    std::uint32_t& error) const noexcept {
    error = kErrorInvalidHandle;
    if (heap == 0U || heap != processHeapHandle_) return false;
    error = kErrorInvalidParameter;
    if ((flags & ~kHeapNoSerialize) != 0U) return false;
    if (address == 0U) {
        error = 0U;
        return true;
    }
    const auto* allocation = findAllocation(address, AllocationKind::processHeap);
    if (allocation == nullptr || memory_ == nullptr) {
        return false;
    }
    error = 0U;
    return true;
}

bool GuestMemoryManager64::heapFree(
    std::uint64_t heap, std::uint32_t flags, std::uint64_t address,
    std::uint32_t& error) noexcept {
    error = kErrorInvalidHandle;
    if (heap == 0U || heap != processHeapHandle_) return false;
    error = kErrorInvalidParameter;
    if ((flags & ~kHeapNoSerialize) != 0U || address == 0U) return false;
    auto* allocation = findAllocation(address, AllocationKind::processHeap);
    if (allocation == nullptr || memory_ == nullptr) return false;
    if (!memory_->unmap(address, allocation->mappedSize)) {
        error = kWin32ErrorNoAccess64;
        return false;
    }
    allocations_.erase(std::remove_if(
        allocations_.begin(), allocations_.end(), [address](const Allocation& item) {
            return item.base == address &&
                item.kind == AllocationKind::processHeap;
        }), allocations_.end());
    error = 0U;
    return true;
}

Win32ApiInstallResult64 registerMemoryWin32Apis64(
    ApiRegistry& registry, GuestApiDispatcher64& dispatcher,
    cpu::Memory64& memory, Win32ApiEnvironment64& environment,
    GuestMemoryManager64& manager, std::uint64_t thunkBase) {
    Win32ApiInstallResult64 result{};
    result.thunkBase = thunkBase;
    if (thunkBase == 0U || thunkBase % kThunkStride != 0U ||
        thunkBase > kMaximumUserAddress ||
        kThunkBytes > kMaximumUserAddress + 1U - thunkBase) {
        result.error = "Invalid x64 memory API thunk range";
        return result;
    }

    constexpr std::array<const char*, kMemoryWin32Api64Count> names{
        "VirtualAlloc", "VirtualProtect", "VirtualFree", "GetProcessHeap",
        "HeapAlloc", "HeapReAlloc", "HeapSize", "HeapValidate", "HeapFree"
    };
    for (std::size_t index = 0U; index < names.size(); ++index) {
        pe::ImportedSymbol symbol{};
        symbol.name = names[index];
        const auto address = thunkBase + index * kThunkStride;
        if (dispatcher.hasHandler(address) ||
            registry.resolve("kernel32.dll", symbol).status == ApiLookupStatus::found ||
            registry.resolve("kernelbase.dll", symbol).status == ApiLookupStatus::found) {
            result.error = "Duplicate x64 memory API registration";
            return result;
        }
    }

    std::uint32_t initializationError = 0U;
    if (!manager.initialize(initializationError)) {
        result.error = "Could not initialize the guest process heap";
        return result;
    }
    if (!memory.map(thunkBase, kThunkBytes,
                    cpu::MemoryPermissions64{true, true, false})) {
        std::string ignored;
        static_cast<void>(manager.release(ignored));
        result.error = "Could not map x64 memory API thunks";
        return result;
    }
    struct MappingGuard {
        Memory64& memory;
        std::uint64_t base;
        bool active{true};
        ~MappingGuard() {
            if (active) static_cast<void>(memory.unmap(base, kThunkBytes));
        }
    } mapping{memory, thunkBase};

    std::vector<std::uint8_t> code;
    try {
        code.assign(static_cast<std::size_t>(kThunkBytes), 0x90U);
    } catch (...) {
        std::string ignored;
        static_cast<void>(manager.release(ignored));
        result.error = "Could not allocate x64 memory API thunk bytes";
        return result;
    }
    for (std::size_t index = 0U; index < names.size(); ++index) {
        code[index * kThunkStride] = 0x0FU;
        code[index * kThunkStride + 1U] = 0x0BU;
    }
    if (!memory.writeBytes(thunkBase, code) ||
        !memory.protect(thunkBase, kThunkBytes,
                        cpu::MemoryPermissions64{true, false, true})) {
        std::string ignored;
        static_cast<void>(manager.release(ignored));
        result.error = "Could not initialize x64 memory API thunk code";
        return result;
    }

    const std::array<ApiDefinition, kMemoryWin32Api64Count> definitions{{
        {"VirtualAlloc", [&manager, &environment](CpuState64& state, Memory64&) {
            std::uint64_t address = 0U;
            std::uint32_t error = 0U;
            if (!manager.virtualAlloc(argument(state, 0U), argument(state, 1U),
                    static_cast<std::uint32_t>(argument(state, 2U)),
                    static_cast<std::uint32_t>(argument(state, 3U)), address, error)) {
                environment.setLastError(error);
            }
            setReturnValue(state, address);
            return true;
        }},
        {"VirtualProtect", [&manager, &environment](CpuState64& state, Memory64&) {
            std::uint32_t error = 0U;
            const bool success = manager.virtualProtect(
                argument(state, 0U), argument(state, 1U),
                static_cast<std::uint32_t>(argument(state, 2U)),
                argument(state, 3U), error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        }},
        {"VirtualFree", [&manager, &environment](CpuState64& state, Memory64&) {
            std::uint32_t error = 0U;
            const bool success = manager.virtualFree(
                argument(state, 0U), argument(state, 1U),
                static_cast<std::uint32_t>(argument(state, 2U)), error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        }},
        {"GetProcessHeap", [&manager, &environment](CpuState64& state, Memory64&) {
            const auto handle = manager.processHeapHandle();
            if (handle == 0U) environment.setLastError(kErrorNotEnoughMemory);
            setReturnValue(state, handle);
            return true;
        }},
        {"HeapAlloc", [&manager, &environment](CpuState64& state, Memory64&) {
            std::uint64_t address = 0U;
            std::uint32_t error = 0U;
            if (!manager.heapAlloc(argument(state, 0U),
                    static_cast<std::uint32_t>(argument(state, 1U)),
                    argument(state, 2U), address, error)) {
                environment.setLastError(error);
            }
            setReturnValue(state, address);
            return true;
        }},
        {"HeapReAlloc", [&manager, &environment](CpuState64& state, Memory64&) {
            std::uint64_t address = 0U;
            std::uint32_t error = 0U;
            if (!manager.heapReAlloc(argument(state, 0U),
                    static_cast<std::uint32_t>(argument(state, 1U)),
                    argument(state, 2U), argument(state, 3U), address, error)) {
                environment.setLastError(error);
            }
            setReturnValue(state, address);
            return true;
        }},
        {"HeapSize", [&manager, &environment](CpuState64& state, Memory64&) {
            std::uint32_t error = 0U;
            const auto size = manager.heapSize(argument(state, 0U),
                static_cast<std::uint32_t>(argument(state, 1U)),
                argument(state, 2U), error);
            if (error != 0U) environment.setLastError(error);
            setReturnValue(state, size);
            return true;
        }},
        {"HeapValidate", [&manager, &environment](CpuState64& state, Memory64&) {
            std::uint32_t error = 0U;
            const bool valid = manager.heapValidate(argument(state, 0U),
                static_cast<std::uint32_t>(argument(state, 1U)),
                argument(state, 2U), error);
            if (!valid) environment.setLastError(error);
            setReturnValue(state, valid ? 1U : 0U);
            return true;
        }},
        {"HeapFree", [&manager, &environment](CpuState64& state, Memory64&) {
            std::uint32_t error = 0U;
            const bool success = manager.heapFree(argument(state, 0U),
                static_cast<std::uint32_t>(argument(state, 1U)),
                argument(state, 2U), error);
            if (!success) environment.setLastError(error);
            setReturnValue(state, success ? 1U : 0U);
            return true;
        }}
    }};

    const bool hadKernel32 = registry.hasModule("kernel32.dll");
    const bool hadKernelbase = registry.hasModule("kernelbase.dll");
    std::array<bool, kMemoryWin32Api64Count> dispatcherAdded{};
    std::array<bool, kMemoryWin32Api64Count> kernel32Added{};
    std::array<bool, kMemoryWin32Api64Count> kernelbaseAdded{};
    const auto rollback = [&]() {
        for (std::size_t index = 0U; index < names.size(); ++index) {
            const auto address = thunkBase + index * kThunkStride;
            if (dispatcherAdded[index]) {
                static_cast<void>(dispatcher.unregisterHandler(address));
            }
            if (kernel32Added[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernel32.dll", names[index], address));
            }
            if (kernelbaseAdded[index]) {
                static_cast<void>(registry.unregisterFunction(
                    "kernelbase.dll", names[index], address));
            }
        }
        if (!hadKernel32) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernel32.dll"));
        }
        if (!hadKernelbase) {
            static_cast<void>(registry.unregisterModuleIfEmpty("kernelbase.dll"));
        }
        std::string ignored;
        static_cast<void>(manager.release(ignored));
        static_cast<void>(memory.unmap(thunkBase, kThunkBytes));
        mapping.active = false;
    };

    try {
        for (std::size_t index = 0U; index < names.size(); ++index) {
            const auto address = thunkBase + index * kThunkStride;
            dispatcherAdded[index] =
                dispatcher.registerHandler(address, definitions[index].handler);
            if (!dispatcherAdded[index]) throw 0;
            kernel32Added[index] = registry.registerFunction(
                "kernel32.dll", definitions[index].name, address);
            if (!kernel32Added[index]) throw 0;
            kernelbaseAdded[index] = registry.registerFunction(
                "kernelbase.dll", definitions[index].name, address);
            if (!kernelbaseAdded[index]) throw 0;
        }
    } catch (...) {
        rollback();
        result.error = "Could not register x64 memory APIs; changes were rolled back";
        return result;
    }

    mapping.active = false;
    result.success = true;
    result.apiCount = definitions.size();
    return result;
}

} // namespace wincompat::runtime
