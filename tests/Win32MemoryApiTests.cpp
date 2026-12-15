#include "wincompat/runtime/Win32MemoryApi.hpp"
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>
namespace {
using namespace wincompat;
constexpr std::uint32_t iat=0x3000U,codeBase=0x4000U;
constexpr std::uint32_t coreThunk=0x7000U,memoryThunk=0x7200U;
constexpr std::uint32_t stackBase=0x8000U,stackSize=512U,stackTop=stackBase+stackSize;
bool expect(bool v,const char* m){if(!v)std::cerr<<"FAILED: "<<m<<'\n';return v;}
std::uint32_t reg(const cpu::CpuState32& s,cpu::Register32 r){
 return s.registers[static_cast<std::size_t>(r)];
}
bool prepare(cpu::Memory32& m){
 const std::array<std::uint8_t,7> c{0xFFU,0x15U,0x00U,0x30U,0x00U,0x00U,0x90U};
 return m.map(iat,4U,{true,true,false})&&
   m.map(codeBase,static_cast<std::uint32_t>(c.size()),{true,true,false})&&
   m.map(0x5000U,16U,{true,true,false})&&
   m.writeBytes(codeBase,c)&&m.protect(codeBase,static_cast<std::uint32_t>(c.size()),{true,false,true});
}
std::uint32_t resolve(const runtime::ApiRegistry& r,std::string_view module,std::string_view name){
 pe::ImportedSymbol s{};s.name=std::string(name);const auto x=r.resolve(module,s);
 return x.status==runtime::ApiLookupStatus::found?x.guestAddress:0U;
}
bool setIat(cpu::Memory32& m,std::uint32_t p){
 return m.protect(iat,4U,{true,true,false})&&m.write32(iat,p)&&
   m.protect(iat,4U,{true,false,false});
}
cpu::ExecutionResult invoke(cpu::Memory32& m,cpu::Stack32& st,
 const runtime::GuestApiDispatcher& d,std::uint32_t thunk,
 const std::vector<std::uint32_t>& args={}){
 if(!setIat(m,thunk)||!st.setStackPointer(stackTop)){
  cpu::ExecutionResult r{};r.reason=cpu::StopReason::invalidState;return r;
 }
 for(auto i=args.rbegin();i!=args.rend();++i)if(!st.push32(*i)){
  cpu::ExecutionResult r{};r.reason=cpu::StopReason::stackFault;return r;
 }
 return runtime::run32WithApiDispatch(m,st,codeBase,7U,{},d);
}
}
int main(){
 bool ok=true;cpu::Memory32 memory(32768U);cpu::Stack32 stack(memory,stackBase,stackSize);
 runtime::ApiRegistry registry;runtime::GuestApiDispatcher dispatcher;
 runtime::Win32ApiEnvironment environment(10U,20U);runtime::GuestMemoryManager manager(memory);
 ok&=expect(stack.valid(),"creates guest stack");
 ok&=expect(manager.processHeapReady() &&
                manager.processHeapHandle() != 0U &&
                memory.canRead(manager.processHeapHandle(),0x1000U) &&
                memory.canWrite(manager.processHeapHandle(),0x1000U) &&
                !memory.canExecute(manager.processHeapHandle(),0x1000U),
            "maps a stable non-executable guest process-heap anchor");
 ok&=expect(prepare(memory),"maps guest code and IAT");
 const auto base=runtime::registerCoreWin32Apis(registry,dispatcher,memory,environment,coreThunk);
 ok&=expect(base.success&&base.apiCount==12U,"installs base Win32 APIs");
 const auto install=runtime::registerMemoryWin32Apis(registry,dispatcher,memory,environment,manager,memoryThunk);
 ok&=expect(install.success&&install.apiCount==10U,"installs nine memory-management APIs");
 const auto va=resolve(registry,"kernel32.dll","VirtualAlloc");
 const auto vp=resolve(registry,"kernel32.dll","VirtualProtect");
 const auto vf=resolve(registry,"kernelbase.dll","VirtualFree");
 const auto gp=resolve(registry,"kernel32.dll","GetProcessHeap");
 const auto ha=resolve(registry,"kernel32.dll","HeapAlloc");
 const auto hr=resolve(registry,"kernel32.dll","HeapReAlloc");
 const auto hs=resolve(registry,"kernel32.dll","HeapSize");
 const auto hv=resolve(registry,"kernel32.dll","HeapValidate");
 const auto hf=resolve(registry,"kernelbase.dll","HeapFree");
 ok&=expect(va&&vp&&vf&&gp&&ha&&hr&&hs&&hv&&hf,
             "registers exports in kernel32 and kernelbase");

 auto r=invoke(memory,stack,dispatcher,va,{0U,4096U,0x3000U,0x04U});
 const auto committed=reg(r.state,cpu::Register32::eax);
 ok&=expect(r.completed()&&committed,"VirtualAlloc reserves and commits memory");
 ok&=expect(memory.write32(committed,0x12345678U),"committed memory is writable");
 std::uint32_t word=0U;
 ok&=expect(memory.read32(committed,word)&&word==0x12345678U,"guest data persists");
 r=invoke(memory,stack,dispatcher,vf,{committed,0U,0x8000U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,"VirtualFree releases allocation");
 ok&=expect(!memory.read32(committed,word),"released memory is unmapped");

 r=invoke(memory,stack,dispatcher,va,{0U,4096U,0x2000U,0x01U});
 const auto reserved=reg(r.state,cpu::Register32::eax);
 ok&=expect(r.completed()&&reserved,"VirtualAlloc reserves without committing");
 ok&=expect(!memory.read32(reserved,word)&&!memory.write32(reserved,0U),"reserved pages are inaccessible");
 r=invoke(memory,stack,dispatcher,va,{reserved,4096U,0x1000U,0x04U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==reserved,"VirtualAlloc commits an existing reservation");
 ok&=expect(memory.write32(reserved,0xAABBCCDDU),"committed reservation becomes writable");
 r=invoke(memory,stack,dispatcher,vf,{reserved,4096U,0x4000U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,"VirtualFree decommits pages");
 ok&=expect(!memory.read32(reserved,word),"decommitted pages become inaccessible");
 r=invoke(memory,stack,dispatcher,vf,{reserved,0U,0x8000U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,"VirtualFree releases decommitted reservation");
 ok&=expect(manager.allocationCount()==0U,"virtual allocation bookkeeping is cleared");

 r=invoke(memory,stack,dispatcher,va,{0U,4096U,0x2000U,0x01U});
 const auto reserved2=reg(r.state,cpu::Register32::eax);
 r=invoke(memory,stack,dispatcher,va,{reserved2+4096U,4096U,0x2000U,0x04U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==0U,"rejects unaligned explicit reserve address");
 r=invoke(memory,stack,dispatcher,vf,{reserved2,0U,0x8000U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,"cleans up alignment test reservation");


 // VirtualProtect applies page-rounded protections and returns the old value.
 r=invoke(memory,stack,dispatcher,va,{0U,12288U,0x3000U,0x04U});
 const auto protectedBase=reg(r.state,cpu::Register32::eax);
 ok&=expect(r.completed()&&protectedBase,"allocates three pages for VirtualProtect");
 r=invoke(memory,stack,dispatcher,vp,{protectedBase+4096U,16U,0x02U,0x5000U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,
             "VirtualProtect changes the protection of a middle page");
 std::uint32_t oldProtection=0U;
 ok&=expect(memory.read32(0x5000U,oldProtection)&&oldProtection==0x04U,
             "VirtualProtect returns the previous PAGE_READWRITE value");
 ok&=expect(memory.write32(protectedBase,0x11111111U)&&
                !memory.write32(protectedBase+4096U,0x22222222U)&&
                memory.write32(protectedBase+8192U,0x33333333U),
             "VirtualProtect changes only the requested page");
 r=invoke(memory,stack,dispatcher,vp,{protectedBase,12288U,0x04U,0x5000U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,
             "VirtualProtect restores protection across split guest regions");
 ok&=expect(memory.read32(0x5000U,oldProtection)&&oldProtection==0x04U,
             "whole-range VirtualProtect returns the first page's old protection");
 ok&=expect(memory.write32(protectedBase+4096U,0x44444444U),
             "restored middle page is writable again");
 r=invoke(memory,stack,dispatcher,vf,{protectedBase,0U,0x8000U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,
             "releases the VirtualProtect test allocation");

 r=invoke(memory,stack,dispatcher,gp);const auto heap=reg(r.state,cpu::Register32::eax);
 ok&=expect(r.completed()&&heap==manager.processHeapHandle(),"GetProcessHeap returns process heap handle");
 r=invoke(memory,stack,dispatcher,ha,{heap,0x08U,128U});
 const auto block=reg(r.state,cpu::Register32::eax);
 ok&=expect(r.completed()&&block,"HeapAlloc creates a guest heap block");
 std::uint8_t byte=0xFFU;
 ok&=expect(memory.read8(block,byte)&&byte==0U,"new heap blocks are zero initialized");
 ok&=expect(memory.write32(block,0x0BADF00DU),"heap block is writable");

 r=invoke(memory,stack,dispatcher,hs,{heap,0U,block});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==4096U,
             "HeapSize reports the page-backed allocation size");
 r=invoke(memory,stack,dispatcher,hv,{heap,0U,block});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,
             "HeapValidate accepts a live heap block");
 r=invoke(memory,stack,dispatcher,hv,{heap,0U,0U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,
             "HeapValidate accepts a valid whole-heap check");

 r=invoke(memory,stack,dispatcher,hr,{heap,0x08U,block,8192U});
 const auto grownBlock=reg(r.state,cpu::Register32::eax);
 ok&=expect(r.completed()&&grownBlock&&grownBlock!=block,
             "HeapReAlloc grows a block into a new guest allocation");
 std::uint32_t copiedValue=0U;
 ok&=expect(memory.read32(grownBlock,copiedValue)&&copiedValue==0x0BADF00DU,
             "HeapReAlloc preserves the original block contents");
 ok&=expect(memory.read8(grownBlock+4096U,byte)&&byte==0U,
             "HeapReAlloc zeroes newly added memory with HEAP_ZERO_MEMORY");
 ok&=expect(!memory.read32(block,word),
             "HeapReAlloc releases the old block after moving it");
 r=invoke(memory,stack,dispatcher,hs,{heap,0U,grownBlock});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==8192U,
             "HeapSize reports the reallocated block size");
 r=invoke(memory,stack,dispatcher,hv,{heap,0U,grownBlock});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,
             "HeapValidate accepts the reallocated block");
 r=invoke(memory,stack,dispatcher,hv,{heap,0U,block});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==0U,
             "HeapValidate rejects a pointer moved by HeapReAlloc");

 r=invoke(memory,stack,dispatcher,hf,{heap,0U,grownBlock});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==1U,
             "HeapFree releases the reallocated heap block");
 ok&=expect(!memory.read32(grownBlock,word)&&manager.allocationCount()==0U,
             "freed heap block is unmapped and untracked");
 r=invoke(memory,stack,dispatcher,hs,{heap,0U,grownBlock});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==0xFFFFFFFFU,
             "HeapSize reports SIZE_T(-1) for an invalid block");
 r=invoke(memory,stack,dispatcher,hv,{heap,0U,grownBlock});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==0U,
             "HeapValidate rejects a freed block");

 r=invoke(memory,stack,dispatcher,ha,{0x11111111U,0U,64U});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==0U,
             "HeapAlloc rejects unknown heap handle");
 ok&=expect(environment.lastError()==runtime::kWin32ErrorInvalidParameter,
             "invalid heap handle sets ERROR_INVALID_PARAMETER");
 r=invoke(memory,stack,dispatcher,hf,{heap,0U,grownBlock});
 ok&=expect(r.completed()&&reg(r.state,cpu::Register32::eax)==0U,
             "HeapFree rejects double free");
 return ok?EXIT_SUCCESS:EXIT_FAILURE;
}
