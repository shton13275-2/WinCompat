#include "wincompat/runtime/Win32MemoryApi.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace wincompat::runtime {
namespace {
using cpu::CpuState32;
using cpu::Memory32;
using cpu::MemoryPermissions;
using cpu::Register32;
using cpu::Stack32;
constexpr std::uint32_t kPageSize=0x1000U;
constexpr std::uint32_t kGranularity=0x10000U;
constexpr std::uint32_t kThunkStride=16U;
constexpr std::uint32_t kThunkBytes=
    static_cast<std::uint32_t>(kMemoryWin32ApiCount)*kThunkStride;
constexpr std::uint32_t kHeapFlags=kHeapNoSerialize|kHeapZeroMemory;
std::uint32_t guestProtection(MemoryPermissions permissions) noexcept {
    if(permissions.executable) return permissions.writable?kPageExecuteReadWrite:
        permissions.readable?kPageExecuteRead:kPageExecute;
    return permissions.writable?kPageReadWrite:
        permissions.readable?kPageReadOnly:kPageNoAccess;
}
void setEax(CpuState32& s,std::uint32_t v) noexcept {
    s.registers[static_cast<std::size_t>(Register32::eax)]=v;
}
bool argument(const Memory32& m,const Stack32& s,std::size_t i,
              std::uint32_t& v) noexcept {
    const auto a=static_cast<std::uint64_t>(s.stackPointer())+4ULL+
        static_cast<std::uint64_t>(i)*4ULL;
    return a<=std::numeric_limits<std::uint32_t>::max() &&
        m.read32(static_cast<std::uint32_t>(a),v);
}
struct Definition { const char* name; std::uint32_t cleanup; GuestApiHandler fn; };
} // namespace

GuestMemoryManager::GuestMemoryManager(
    cpu::Memory32& m,
    std::uint32_t base,
    std::uint32_t processHeapAddress) noexcept
    : memory_(&m),
      nextAddress_(base==0U?0x10000000U:base),
      processHeapAddress_(processHeapAddress) {
    if (memory_ != nullptr && processHeapAddress_ != 0U &&
        (processHeapAddress_ % kPageSize) == 0U) {
        processHeapMapped_ = memory_->map(
            processHeapAddress_, kPageSize,
            MemoryPermissions{true, true, false});
        if (!processHeapMapped_) {
            processHeapAddress_ = 0U;
        }
    } else {
        processHeapAddress_ = 0U;
    }
}

GuestMemoryManager::~GuestMemoryManager() {
    if (memory_ != nullptr && processHeapMapped_) {
        static_cast<void>(memory_->unmap(
            processHeapAddress_, kPageSize));
        processHeapMapped_ = false;
        processHeapAddress_ = 0U;
    }
}

bool GuestMemoryManager::roundToPage(std::uint32_t size,
    std::uint32_t& rounded) noexcept {
    if(size==0U) return false;
    const auto n=(static_cast<std::uint64_t>(size)+kPageSize-1ULL)&
        ~static_cast<std::uint64_t>(kPageSize-1U);
    if(n>std::numeric_limits<std::uint32_t>::max()) return false;
    rounded=static_cast<std::uint32_t>(n); return true;
}
bool GuestMemoryManager::translateProtection(std::uint32_t p,
    MemoryPermissions& m) noexcept {
    switch(p) {
    case kPageNoAccess: m={false,false,false}; return true;
    case kPageReadOnly: m={true,false,false}; return true;
    case kPageReadWrite: m={true,true,false}; return true;
    case kPageExecute: m={false,false,true}; return true;
    case kPageExecuteRead: m={true,false,true}; return true;
    case kPageExecuteReadWrite: m={true,true,true}; return true;
    default: return false;
    }
}
GuestMemoryManager::Allocation* GuestMemoryManager::findAllocation(
    std::uint32_t base,Kind kind) noexcept {
    for(auto& a:allocations_) if(a.base==base&&a.kind==kind) return &a;
    return nullptr;
}
const GuestMemoryManager::Allocation* GuestMemoryManager::findAllocation(
    std::uint32_t base,Kind kind) const noexcept {
    for(const auto& a:allocations_) if(a.base==base&&a.kind==kind) return &a;
    return nullptr;
}
bool GuestMemoryManager::allocateNew(std::uint32_t size,
    MemoryPermissions permissions,Kind kind,bool committed,
    std::uint32_t allocationProtection,
    std::uint32_t& base) noexcept {
    if(memory_==nullptr||size==0U||
       memory_->mappedBytes()>memory_->capacityBytes()||
       static_cast<std::size_t>(size)>
           memory_->capacityBytes()-memory_->mappedBytes()) return false;
    auto candidate=(static_cast<std::uint64_t>(nextAddress_)+kGranularity-1ULL)&
        ~static_cast<std::uint64_t>(kGranularity-1U);
    constexpr std::uint64_t upper=0x70000000ULL;
    constexpr std::size_t attempts=16384U;
    for(std::size_t i=0;i<attempts&&candidate+size<=upper;++i) {
        const auto guestBase=static_cast<std::uint32_t>(candidate);
        if(memory_->map(guestBase,size,permissions)) {
            try { allocations_.push_back(
                {guestBase,size,kind,committed,allocationProtection}); }
            catch(...) { static_cast<void>(memory_->unmap(guestBase,size)); return false; }
            const auto next=candidate+size;
            nextAddress_=static_cast<std::uint32_t>(
                (next+kGranularity-1ULL)&
                ~static_cast<std::uint64_t>(kGranularity-1U));
            base=guestBase; return true;
        }
        candidate+=kGranularity;
    }
    return false;
}
bool GuestMemoryManager::virtualAlloc(std::uint32_t requested,
    std::uint32_t size,std::uint32_t type,std::uint32_t protect,
    std::uint32_t& address) noexcept {
    address=0U;
    std::uint32_t rounded=0U;
    if(!roundToPage(size,rounded)||type==0U||
       (type&~(kMemCommit|kMemReserve))!=0U) return false;
    MemoryPermissions permissions{};
    if(!translateProtection(protect,permissions)) return false;
    const bool reserve=(type&kMemReserve)!=0U;
    const bool commit=(type&kMemCommit)!=0U;
    if(!reserve&&!commit) return false;
    if(reserve) {
        if(requested!=0U&&requested%kGranularity!=0U) return false;
        const auto initial=commit?permissions:
            MemoryPermissions{false,false,false};
        std::uint32_t base=0U;
        if(requested==0U) {
            if(!allocateNew(rounded,initial,Kind::virtualMemory,commit,
                            protect,base))
                return false;
        } else {
            if(memory_==nullptr||!memory_->map(requested,rounded,initial))
                return false;
            try { allocations_.push_back(
                {requested,rounded,Kind::virtualMemory,commit,protect}); }
            catch(...) { static_cast<void>(memory_->unmap(requested,rounded)); return false; }
            base=requested;
        }
        address=base; return true;
    }
    // This first version commits one complete reservation, not subranges.
    if(requested==0U) return false;
    auto* a=findAllocation(requested,Kind::virtualMemory);
    if(a==nullptr||a->size!=rounded) return false;
    if(!a->committed) {
        if(memory_==nullptr||!memory_->protect(a->base,a->size,permissions))
            return false;
        a->committed=true;
    }
    address=a->base; return true;
}
bool GuestMemoryManager::virtualFree(std::uint32_t address,
    std::uint32_t size,std::uint32_t type) noexcept {
    if(memory_==nullptr||address==0U) return false;
    auto* a=findAllocation(address,Kind::virtualMemory);
    if(a==nullptr) return false;
    if(type==kMemRelease) {
        if(size!=0U) return false;
        const auto base=a->base; const auto bytes=a->size;
        if(!memory_->unmap(base,bytes)) return false;
        for(auto i=allocations_.begin();i!=allocations_.end();++i) {
            if(i->base==base&&i->kind==Kind::virtualMemory) {
                allocations_.erase(i); break;
            }
        }
        nextAddress_=std::min(nextAddress_,base); return true;
    }
    if(type==kMemDecommit) {
        std::uint32_t rounded=0U;
        if(!roundToPage(size,rounded)||rounded!=a->size) return false;
        if(a->committed&&!memory_->protect(a->base,a->size,{false,false,false}))
            return false;
        a->committed=false; return true;
    }
    return false;
}
bool GuestMemoryManager::virtualProtect(
    std::uint32_t address,
    std::uint32_t size,
    std::uint32_t protection,
    std::uint32_t oldProtectionAddress) noexcept {
    if (memory_ == nullptr || address == 0U || size == 0U) {
        return false;
    }
    MemoryPermissions newPermissions{};
    if (!translateProtection(protection, newPermissions)) {
        return false;
    }

    constexpr std::uint64_t pageSize = 0x1000ULL;
    const auto begin = static_cast<std::uint64_t>(address) &
        ~(pageSize - 1ULL);
    const auto requestedEnd = static_cast<std::uint64_t>(address) + size;
    constexpr auto addressSpaceEnd =
        static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1ULL;
    if (requestedEnd > addressSpaceEnd) {
        return false;
    }
    const auto end = (requestedEnd + pageSize - 1ULL) & ~(pageSize - 1ULL);
    if (end > addressSpaceEnd || end <= begin ||
        end - begin > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }

    bool containedInCommittedAllocation = false;
    for (const auto& allocation : allocations_) {
        const auto allocationBegin =
            static_cast<std::uint64_t>(allocation.base);
        const auto allocationEnd = allocationBegin + allocation.size;
        if (allocation.committed && begin >= allocationBegin &&
            end <= allocationEnd) {
            containedInCommittedAllocation = true;
            break;
        }
    }
    if (!containedInCommittedAllocation) {
        return false;
    }

    MemoryPermissions oldPermissions{};
    if (!memory_->permissionsAt(static_cast<std::uint32_t>(begin),
                                 oldPermissions)) {
        return false;
    }

    std::uint32_t oldProtection = 0U;
    if (!oldPermissions.readable && !oldPermissions.writable &&
        !oldPermissions.executable) {
        oldProtection = kPageNoAccess;
    } else if (oldPermissions.readable && !oldPermissions.writable &&
               !oldPermissions.executable) {
        oldProtection = kPageReadOnly;
    } else if (oldPermissions.readable && oldPermissions.writable &&
               !oldPermissions.executable) {
        oldProtection = kPageReadWrite;
    } else if (!oldPermissions.readable && !oldPermissions.writable &&
               oldPermissions.executable) {
        oldProtection = kPageExecute;
    } else if (oldPermissions.readable && !oldPermissions.writable &&
               oldPermissions.executable) {
        oldProtection = kPageExecuteRead;
    } else if (oldPermissions.readable && oldPermissions.writable &&
               oldPermissions.executable) {
        oldProtection = kPageExecuteReadWrite;
    } else {
        return false;
    }

    if (oldProtectionAddress == 0U ||
        !memory_->canWrite(oldProtectionAddress, sizeof(std::uint32_t))) {
        return false;
    }

    const auto outputBegin =
        static_cast<std::uint64_t>(oldProtectionAddress);
    const auto outputEnd = outputBegin + sizeof(std::uint32_t);
    const bool outputOverlapsProtectedRange =
        outputBegin < end && begin < outputEnd;
    if (outputOverlapsProtectedRange &&
        !memory_->write32(oldProtectionAddress, oldProtection)) {
        return false;
    }

    if (!memory_->protect(
            static_cast<std::uint32_t>(begin),
            static_cast<std::uint32_t>(end - begin),
            newPermissions)) {
        return false;
    }

    if (!outputOverlapsProtectedRange &&
        !memory_->write32(oldProtectionAddress, oldProtection)) {
        return false;
    }
    return true;
}
std::uint32_t GuestMemoryManager::processHeapHandle() const noexcept {
    return processHeapMapped_ ? processHeapAddress_ : 0U;
}

bool GuestMemoryManager::processHeapReady() const noexcept {
    return memory_ != nullptr && processHeapMapped_ &&
        processHeapAddress_ != 0U &&
        memory_->canRead(processHeapAddress_, kPageSize) &&
        memory_->canWrite(processHeapAddress_, kPageSize) &&
        !memory_->canExecute(processHeapAddress_, kPageSize);
}
bool GuestMemoryManager::heapReAlloc(
    std::uint32_t heap,
    std::uint32_t flags,
    std::uint32_t address,
    std::uint32_t size,
    std::uint32_t& reallocatedAddress) noexcept {
    reallocatedAddress = 0U;
    if (memory_ == nullptr || heap == 0U || heap != processHeapHandle() ||
        (flags & ~kHeapFlags) != 0U || address == 0U) {
        return false;
    }

    const auto* original = findAllocation(address, Kind::processHeap);
    if (original == nullptr) {
        return false;
    }
    const auto originalSize = original->size;
    std::uint32_t roundedSize = 0U;
    if (!roundToPage(size, roundedSize)) {
        return false;
    }

    // Keep the current block when its backing pages already satisfy the size.
    if (roundedSize <= originalSize) {
        reallocatedAddress = address;
        return true;
    }

    std::vector<std::uint8_t> preservedBytes;
    try {
        preservedBytes.resize(originalSize);
    } catch (...) {
        return false;
    }
    if (!memory_->readBytes(address, preservedBytes)) {
        return false;
    }

    std::uint32_t newAddress = 0U;
    if (!allocateNew(
            roundedSize, {true, true, false},
            Kind::processHeap, true, kPageReadWrite, newAddress)) {
        return false;
    }

    const auto discardNewBlock = [&]() {
        static_cast<void>(memory_->unmap(newAddress, roundedSize));
        for (auto it = allocations_.begin(); it != allocations_.end(); ++it) {
            if (it->base == newAddress &&
                it->kind == Kind::processHeap) {
                allocations_.erase(it);
                break;
            }
        }
        nextAddress_ = std::min(nextAddress_, newAddress);
    };

    if (!memory_->writeBytes(newAddress, preservedBytes)) {
        discardNewBlock();
        return false;
    }
    if (!memory_->unmap(address, originalSize)) {
        discardNewBlock();
        return false;
    }

    for (auto it = allocations_.begin(); it != allocations_.end(); ++it) {
        if (it->base == address && it->kind == Kind::processHeap) {
            allocations_.erase(it);
            break;
        }
    }
    nextAddress_ = std::min(nextAddress_, address);
    reallocatedAddress = newAddress;
    return true;
}

std::uint32_t GuestMemoryManager::heapSize(
    std::uint32_t heap,
    std::uint32_t flags,
    std::uint32_t address) const noexcept {
    if (heap == 0U || heap != processHeapHandle() || (flags & ~kHeapNoSerialize) != 0U ||
        address == 0U) {
        return std::numeric_limits<std::uint32_t>::max();
    }
    const auto* allocation = findAllocation(address, Kind::processHeap);
    return allocation == nullptr
        ? std::numeric_limits<std::uint32_t>::max()
        : allocation->size;
}

bool GuestMemoryManager::heapValidate(
    std::uint32_t heap,
    std::uint32_t flags,
    std::uint32_t address) const noexcept {
    if (memory_ == nullptr || heap == 0U ||
        heap != processHeapHandle() ||
        (flags & ~kHeapNoSerialize) != 0U) {
        return false;
    }
    if (address == 0U) {
        return true;
    }
    const auto* allocation = findAllocation(address, Kind::processHeap);
    if (allocation == nullptr) {
        return false;
    }
    MemoryPermissions permissions{};
    return memory_->permissionsAt(address, permissions);
}
bool GuestMemoryManager::heapAlloc(std::uint32_t heap,std::uint32_t flags,
    std::uint32_t size,std::uint32_t& address) noexcept {
    address=0U;
    if(heap==0U||heap!=processHeapHandle()||(flags&~kHeapFlags)!=0U) return false;
    std::uint32_t rounded=0U;
    if(!roundToPage(size,rounded)) return false;
    return allocateNew(rounded,{true,true,false},Kind::processHeap,true,
                       kPageReadWrite,address);
}
bool GuestMemoryManager::heapFree(std::uint32_t heap,std::uint32_t flags,
    std::uint32_t address) noexcept {
    if(memory_==nullptr||heap==0U||heap!=processHeapHandle()||
       (flags&~kHeapNoSerialize)!=0U||address==0U) return false;
    const auto* a=findAllocation(address,Kind::processHeap);
    if(a==nullptr) return false;
    const auto size=a->size;
    if(!memory_->unmap(address,size)) return false;
    for(auto i=allocations_.begin();i!=allocations_.end();++i) {
        if(i->base==address&&i->kind==Kind::processHeap) {
            allocations_.erase(i); break;
        }
    }
    nextAddress_=std::min(nextAddress_,address); return true;
}
std::size_t GuestMemoryManager::allocationCount() const noexcept {
    return allocations_.size();
}

bool GuestMemoryManager::queryMemoryInformation(
    std::uint32_t address,
    GuestMemoryInformation32& information) const noexcept {
    for (const auto& allocation : allocations_) {
        const auto begin = static_cast<std::uint64_t>(allocation.base);
        const auto end = begin + allocation.size;
        if (address < begin || static_cast<std::uint64_t>(address) >= end) {
            continue;
        }
        information.baseAddress = allocation.base;
        information.allocationBase = allocation.base;
        information.regionSize = allocation.size;
        information.allocationProtection = allocation.allocationProtection;
        information.state = allocation.committed ? kMemCommit : kMemReserve;
        information.type = 0x20000U; // MEM_PRIVATE
        if (allocation.committed) {
            MemoryPermissions current{};
            if (memory_ == nullptr ||
                !memory_->permissionsAt(address, current)) return false;
            information.protection = guestProtection(current);
        } else {
            information.protection = 0U;
        }
        return true;
    }
    return false;
}

Win32ApiInstallResult registerMemoryWin32Apis(ApiRegistry& registry,
    GuestApiDispatcher& dispatcher,Memory32& memory,
    Win32ApiEnvironment& environment,GuestMemoryManager& manager,
    std::uint32_t thunkBase) {
    Win32ApiInstallResult result{}; result.thunkBase=thunkBase;
    if(thunkBase%kThunkStride!=0U||
       static_cast<std::uint64_t>(thunkBase)+kThunkBytes>
           static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())+1ULL) {
        result.error="Memory API thunk range is invalid or misaligned"; return result;
    }
    constexpr std::array<const char*,kMemoryWin32ApiCount> names{
        "VirtualAlloc","VirtualProtect","VirtualFree","GetProcessHeap",
        "HeapAlloc","HeapReAlloc","HeapSize","HeapValidate","HeapFree",
        "VirtualQuery"};
    for(std::size_t i=0;i<names.size();++i) {
        const auto address=thunkBase+static_cast<std::uint32_t>(i)*kThunkStride;
        if(dispatcher.hasHandler(address)) {
            result.error="Memory API thunk address is already registered"; return result;
        }
        pe::ImportedSymbol symbol{}; symbol.name=names[i];
        if(registry.resolve("kernel32.dll",symbol).status==ApiLookupStatus::found||
           registry.resolve("kernelbase.dll",symbol).status==ApiLookupStatus::found) {
            result.error="Memory API name is already registered"; return result;
        }
    }
    if(!memory.map(thunkBase,kThunkBytes,{true,true,false})) {
        result.error="Could not map memory API thunk slots"; return result;
    }
    std::vector<std::uint8_t> bytes(kThunkBytes,0x90U);
    for(std::size_t i=0;i<names.size();++i) {
        const auto offset=i*static_cast<std::size_t>(kThunkStride);
        bytes[offset]=0x0FU; bytes[offset+1U]=0x0BU;
    }
    if(!memory.writeBytes(thunkBase,bytes)||
       !memory.protect(thunkBase,kThunkBytes,{true,false,true})) {
        static_cast<void>(memory.unmap(thunkBase,kThunkBytes));
        result.error="Could not initialize memory API thunks"; return result;
    }

    const auto virtualAlloc=[&manager,&environment](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t p=0U,n=0U,t=0U,prot=0U;
        if(!argument(m,st,0,p)||!argument(m,st,1,n)||
           !argument(m,st,2,t)||!argument(m,st,3,prot)) {
            environment.setLastError(kWin32ErrorInvalidParameter); setEax(s,0U); return true;
        }
        std::uint32_t out=0U;
        if(!manager.virtualAlloc(p,n,t,prot,out)) {
            environment.setLastError(kWin32ErrorInvalidParameter); setEax(s,0U); return true;
        }
        setEax(s,out); return true;
    };
    const auto virtualProtect=[&manager,&environment](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t p=0U,n=0U,prot=0U,oldOut=0U;
        if(!argument(m,st,0,p)||!argument(m,st,1,n)||
           !argument(m,st,2,prot)||!argument(m,st,3,oldOut)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(s,0U); return true;
        }
        const bool ok=manager.virtualProtect(p,n,prot,oldOut);
        if(!ok) environment.setLastError(kWin32ErrorInvalidParameter);
        setEax(s,ok?1U:0U); return true;
    };
    const auto virtualFree=[&manager,&environment](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t p=0U,n=0U,t=0U;
        if(!argument(m,st,0,p)||!argument(m,st,1,n)||!argument(m,st,2,t)) {
            environment.setLastError(kWin32ErrorInvalidParameter); setEax(s,0U); return true;
        }
        const bool ok=manager.virtualFree(p,n,t);
        if(!ok) environment.setLastError(kWin32ErrorInvalidParameter);
        setEax(s,ok?1U:0U); return true;
    };
    const auto getProcessHeap=[&manager](
        CpuState32& s,Memory32&,const Stack32&) {
        setEax(s,manager.processHeapHandle()); return true;
    };
    const auto heapAlloc=[&manager,&environment](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t h=0U,f=0U,n=0U;
        if(!argument(m,st,0,h)||!argument(m,st,1,f)||!argument(m,st,2,n)) {
            environment.setLastError(kWin32ErrorInvalidParameter); setEax(s,0U); return true;
        }
        std::uint32_t out=0U;
        if(!manager.heapAlloc(h,f,n,out)) {
            environment.setLastError(kWin32ErrorInvalidParameter); setEax(s,0U); return true;
        }
        setEax(s,out); return true;
    };
    const auto heapReAlloc=[&manager,&environment](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t h=0U,f=0U,p=0U,n=0U;
        if(!argument(m,st,0,h)||!argument(m,st,1,f)||
           !argument(m,st,2,p)||!argument(m,st,3,n)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(s,0U); return true;
        }
        std::uint32_t out=0U;
        if(!manager.heapReAlloc(h,f,p,n,out)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(s,0U); return true;
        }
        setEax(s,out); return true;
    };
    const auto heapSize=[&manager](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t h=0U,f=0U,p=0U;
        if(!argument(m,st,0,h)||!argument(m,st,1,f)||!argument(m,st,2,p)) {
            setEax(s,std::numeric_limits<std::uint32_t>::max());
            return true;
        }
        setEax(s,manager.heapSize(h,f,p)); return true;
    };
    const auto heapValidate=[&manager](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t h=0U,f=0U,p=0U;
        if(!argument(m,st,0,h)||!argument(m,st,1,f)||!argument(m,st,2,p)) {
            setEax(s,0U); return true;
        }
        setEax(s,manager.heapValidate(h,f,p)?1U:0U); return true;
    };
    const auto heapFree=[&manager,&environment](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t h=0U,f=0U,p=0U;
        if(!argument(m,st,0,h)||!argument(m,st,1,f)||!argument(m,st,2,p)) {
            environment.setLastError(kWin32ErrorInvalidParameter); setEax(s,0U); return true;
        }
        const bool ok=manager.heapFree(h,f,p);
        if(!ok) environment.setLastError(kWin32ErrorInvalidParameter);
        setEax(s,ok?1U:0U); return true;
    };
    const auto virtualQuery=[&environment,&manager](
        CpuState32& s,Memory32& m,const Stack32& st) {
        std::uint32_t address=0U,output=0U,outputSize=0U;
        if(!argument(m,st,0U,address)||!argument(m,st,1U,output)||
           !argument(m,st,2U,outputSize)) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(s,0U); return true;
        }
        constexpr std::uint32_t kMemoryBasicInformationSize=32U;
        if(output==0U||!m.canWrite(output,kMemoryBasicInformationSize)) {
            environment.setLastError(kMemoryErrorNoAccess);
            setEax(s,0U); return true;
        }
        if(outputSize<kMemoryBasicInformationSize) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(s,0U); return true;
        }
        GuestMemoryInformation32 information{};
        if(!manager.queryMemoryInformation(address,information)) {
            cpu::MemoryRegionInfo32 region{}; bool mapped=false;
            if(!m.queryAddressSpace(address,region,mapped)) {
                environment.setLastError(kWin32ErrorInvalidParameter);
                setEax(s,0U); return true;
            }
            information.baseAddress=region.base;
            information.allocationBase=mapped?region.base:0U;
            information.regionSize=region.size;
            information.allocationProtection=mapped?guestProtection(region.permissions):0U;
            information.state=mapped?kMemCommit:0x10000U;
            information.protection=mapped?guestProtection(region.permissions):0x01U;
            information.type=mapped?0x20000U:0U;
        }
        if(information.regionSize==0U) {
            environment.setLastError(kWin32ErrorInvalidParameter);
            setEax(s,0U); return true;
        }
        std::array<std::uint8_t,kMemoryBasicInformationSize> bytes{};
        const auto store16=[&bytes](std::size_t offset,std::uint16_t value) {
            bytes[offset]=static_cast<std::uint8_t>(value);
            bytes[offset+1U]=static_cast<std::uint8_t>(value>>8U);
        };
        const auto store32=[&bytes](std::size_t offset,std::uint32_t value) {
            for(std::size_t byte=0U;byte<4U;++byte)
                bytes[offset+byte]=static_cast<std::uint8_t>(value>>(byte*8U));
        };
        store32(0U,information.baseAddress);
        store32(4U,information.allocationBase);
        store32(8U,information.allocationProtection);
        store16(12U,0U); // PartitionId
        store32(16U,information.regionSize);
        store32(20U,information.state);
        store32(24U,information.protection);
        store32(28U,information.type);
        if(!m.writeBytes(output,bytes)) {
            environment.setLastError(kMemoryErrorNoAccess);
            setEax(s,0U); return true;
        }
        setEax(s,kMemoryBasicInformationSize); return true;
    };
    const std::array<Definition,kMemoryWin32ApiCount> definitions{{
        {"VirtualAlloc",16U,virtualAlloc},{"VirtualProtect",16U,virtualProtect},
        {"VirtualFree",12U,virtualFree},{"GetProcessHeap",0U,getProcessHeap},
        {"HeapAlloc",12U,heapAlloc},{"HeapReAlloc",16U,heapReAlloc},
        {"HeapSize",12U,heapSize},{"HeapValidate",12U,heapValidate},
        {"HeapFree",12U,heapFree},{"VirtualQuery",12U,virtualQuery}}};
    for(std::size_t i=0;i<definitions.size();++i) {
        const auto address=thunkBase+static_cast<std::uint32_t>(i)*kThunkStride;
        const auto& d=definitions[i];
        if(!dispatcher.registerHandler(address,d.cleanup,d.fn)||
           !registry.registerFunction("kernel32.dll",d.name,address)||
           !registry.registerFunction("kernelbase.dll",d.name,address)) {
            result.error="Could not register a memory API handler"; return result;
        }
    }
    result.success=true; result.apiCount=definitions.size(); return result;
}
} // namespace wincompat::runtime
