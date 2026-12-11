#include "wincompat/runtime/Win32SystemApi.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <vector>
namespace wincompat::runtime {
namespace {
using cpu::CpuState32; using cpu::Memory32; using cpu::Register32; using cpu::Stack32;
constexpr std::uint32_t kStride=16U;
constexpr std::uint32_t kBytes=static_cast<std::uint32_t>(kSystemWin32ApiCount)*kStride;
constexpr std::uint32_t kVersion=0x4A65000AU, kAcp=1252U, kOem=437U;
constexpr std::size_t kInfoBytes=36U;
void eax(CpuState32& s,std::uint32_t v) noexcept { s.registers[static_cast<std::size_t>(Register32::eax)]=v; }
bool arg(const Memory32& m,const Stack32& s,std::uint32_t& v) noexcept {
 const auto a=static_cast<std::uint64_t>(s.stackPointer())+4ULL;
 return a<=std::numeric_limits<std::uint32_t>::max() && m.read32(static_cast<std::uint32_t>(a),v);
}
void put(std::array<std::uint8_t,kInfoBytes>& b,std::size_t o,std::uint32_t v) noexcept {
 for(std::size_t i=0;i<4U;++i)b[o+i]=static_cast<std::uint8_t>((v>>(i*8U))&0xffU);
}
bool systemInfo(Memory32& m,std::uint32_t a) noexcept {
 std::array<std::uint8_t,kInfoBytes> b{};
 put(b,0U,0U); put(b,4U,4096U); put(b,8U,0x10000U);
 put(b,12U,0x7FFEFFFFU); put(b,16U,1U); put(b,20U,1U);
 put(b,24U,586U); put(b,28U,0x10000U); put(b,32U,6U);
 return m.writeBytes(a,b);
}
struct Def { const char* name; std::uint32_t cleanup; GuestApiHandler handler; };
GuestApiHandler constant(std::uint32_t v){return [v](CpuState32& s,Memory32&,const Stack32&){eax(s,v);return true;};}
}
Win32ApiInstallResult registerSystemWin32Apis(ApiRegistry& registry,GuestApiDispatcher& dispatcher,Memory32& memory,Win32ApiEnvironment& env,std::uint32_t base){
 Win32ApiInstallResult out{}; out.thunkBase=base;
 if(base%kStride){out.error="System API thunk base must be 16-byte aligned";return out;}
 const auto end=static_cast<std::uint64_t>(base)+kBytes;
 if(end>static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())+1ULL){out.error="System API thunk range exceeds guest address space";return out;}
 const auto identity=[&env](CpuState32& s,Memory32& m,const Stack32& st){std::uint32_t v=0;if(!arg(m,st,v)){env.setLastError(kWin32ErrorInvalidParameter);v=0;}eax(s,v);return true;};
 const auto filter=std::make_shared<std::uint32_t>(0U);
 const auto setFilter=[filter,&env](CpuState32& s,Memory32& m,const Stack32& st){std::uint32_t v=0;if(!arg(m,st,v)){env.setLastError(kWin32ErrorInvalidParameter);eax(s,0);return true;}eax(s,*filter);*filter=v;return true;};
 const auto mode=std::make_shared<std::uint32_t>(0U);
 const auto setMode=[mode,&env](CpuState32& s,Memory32& m,const Stack32& st){std::uint32_t v=0;if(!arg(m,st,v)){env.setLastError(kWin32ErrorInvalidParameter);eax(s,0);return true;}eax(s,*mode);*mode=v;return true;};
 const auto getInfo=[&env](CpuState32&,Memory32& m,const Stack32& st){std::uint32_t a=0;if(!arg(m,st,a)||a==0U||!systemInfo(m,a))env.setLastError(kWin32ErrorInvalidParameter);return true;};
 const std::array<Def,kSystemWin32ApiCount> defs{{
 {"GetVersion",0U,constant(kVersion)},{"GetACP",0U,constant(kAcp)},{"GetOEMCP",0U,constant(kOem)},
 {"IsProcessorFeaturePresent",4U,constant(0U)},{"EncodePointer",4U,identity},{"DecodePointer",4U,identity},
 {"SetUnhandledExceptionFilter",4U,setFilter},{"UnhandledExceptionFilter",4U,constant(0U)},
 {"GetSystemInfo",4U,getInfo},{"GetNativeSystemInfo",4U,getInfo},{"SetErrorMode",4U,setMode},
 {"GetCurrentProcessorNumber",0U,constant(0U)},{"DisableThreadLibraryCalls",4U,constant(1U)}
 }};
 for(std::size_t i=0;i<defs.size();++i){
  const auto address=base+static_cast<std::uint32_t>(i)*kStride;
  if(dispatcher.hasHandler(address)){out.error="A system API thunk address is already registered";return out;}
  pe::ImportedSymbol sym{};sym.name=defs[i].name;
  if(registry.resolve("kernel32.dll",sym).status==ApiLookupStatus::found||registry.resolve("kernelbase.dll",sym).status==ApiLookupStatus::found){out.error="A system API name is already registered";return out;}
 }
 if(!memory.map(base,kBytes,cpu::MemoryPermissions{true,true,false})){out.error="Could not map system API thunks";return out;}
 std::vector<std::uint8_t> code(kBytes,0x90U);
 for(std::size_t i=0;i<defs.size();++i){code[i*kStride]=0x0fU;code[i*kStride+1U]=0x0bU;}
 if(!memory.writeBytes(base,code)||!memory.protect(base,kBytes,cpu::MemoryPermissions{true,false,true})){static_cast<void>(memory.unmap(base,kBytes));out.error="Could not initialize system API thunks";return out;}
 for(std::size_t i=0;i<defs.size();++i){
  const auto address=base+static_cast<std::uint32_t>(i)*kStride;
  if(!dispatcher.registerHandler(address,defs[i].cleanup,defs[i].handler)||!registry.registerFunction("kernel32.dll",defs[i].name,address)||!registry.registerFunction("kernelbase.dll",defs[i].name,address)){out.error="Could not register system API handler";return out;}
 }
 out.success=true;out.apiCount=defs.size();return out;
}
} // namespace wincompat::runtime
