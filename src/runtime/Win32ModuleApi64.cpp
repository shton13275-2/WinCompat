#include "wincompat/runtime/Win32ModuleApi64.hpp"
#include "wincompat/pe/PEImage.hpp"
#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <vector>
namespace wincompat::runtime { namespace {
using cpu::CpuState64; using cpu::Memory64; using cpu::Register64;
constexpr std::uint64_t stride=16U, bytes=kModuleWin32Api64Count*stride;
constexpr std::uint64_t maxAddress=0x00007FFFFFFFFFFFULL;
std::uint64_t arg(const CpuState64& s,std::size_t i) noexcept {
 constexpr std::array<Register64,4> r{Register64::rcx,Register64::rdx,Register64::r8,Register64::r9};
 return i<r.size()?s.registers[cpu::registerIndex(r[i])]:0U;
}
void ret(CpuState64& s,std::uint64_t v) noexcept { s.registers[cpu::registerIndex(Register64::rax)]=v; }
bool readString(const Memory64& m,std::uint64_t p,std::size_t limit,std::string& out,bool wide=false) {
 out.clear(); if(!p)return false;
 try { for(std::size_t i=0;i<limit;++i) {
  std::array<std::uint8_t,2> b{};
  if(p>std::numeric_limits<std::uint64_t>::max()-i*(wide?2U:1U) ||
     !m.readBytes(p+i*(wide?2U:1U),std::span<std::uint8_t>(b.data(),wide?2U:1U))) {out.clear();return false;}
  const std::uint32_t c=wide?static_cast<std::uint32_t>(b[0]|(static_cast<std::uint16_t>(b[1])<<8U)):static_cast<std::uint32_t>(b[0]);
  if(!c)return !out.empty();
  if(c<0x20U||c>0x7eU){out.clear();return false;}
  out.push_back(static_cast<char>(c));
 }} catch(...){out.clear();return false;} out.clear();return false;
}

bool utf8ToUtf16(std::string_view input, std::u16string& output) {
 output.clear();
 try {
  for(std::size_t i=0;i<input.size();) {
   const auto first=static_cast<std::uint8_t>(input[i]);
   std::uint32_t cp=0U; std::size_t count=0U;
   if(first<0x80U){cp=first;count=1U;}
   else if((first&0xe0U)==0xc0U){cp=first&0x1fU;count=2U;}
   else if((first&0xf0U)==0xe0U){cp=first&0x0fU;count=3U;}
   else if((first&0xf8U)==0xf0U){cp=first&0x07U;count=4U;}
   else return false;
   if(i+count>input.size()) return false;
   for(std::size_t j=1U;j<count;++j) {
    const auto next=static_cast<std::uint8_t>(input[i+j]);
    if((next&0xc0U)!=0x80U) return false;
    cp=(cp<<6U)|(next&0x3fU);
   }
   if((count==2U&&cp<0x80U)||(count==3U&&cp<0x800U)||
      (count==4U&&cp<0x10000U)||cp==0U||cp>0x10ffffU||
      (cp>=0xd800U&&cp<=0xdfffU)) return false;
   if(cp<=0xffffU) output.push_back(static_cast<char16_t>(cp));
   else {cp-=0x10000U;output.push_back(static_cast<char16_t>(0xd800U+(cp>>10U)));
         output.push_back(static_cast<char16_t>(0xdc00U+(cp&0x3ffU)));}
   i+=count;
  }
 } catch(...) {output.clear();return false;}
 return !output.empty();
}
bool writeModulePath(Memory64& memory, std::uint64_t buffer,
                     std::uint64_t capacity, std::string_view path,
                     bool wide, std::uint64_t& returned,
                     std::uint32_t& error) {
 returned=0U; error=0U;
 if(!buffer||!capacity||capacity>32767U||path.empty()||path.size()>32767U) {
  error=kErrorInvalidParameter64;return false;
 }
 std::vector<std::uint8_t> bytes;
 std::size_t copied=0U;
 std::size_t pathLength=0U;
 try {
  if(wide) {
   std::u16string converted;
   if(!utf8ToUtf16(path,converted)||converted.size()>32767U) {
    error=kErrorInvalidParameter64;return false;
   }
   pathLength=converted.size();
   copied=static_cast<std::size_t>(
       std::min<std::uint64_t>(pathLength,capacity-1U));
   bytes.reserve((copied+1U)*2U);
   for(std::size_t i=0;i<copied;++i) {
    const auto unit=static_cast<std::uint16_t>(converted[i]);
    bytes.push_back(static_cast<std::uint8_t>(unit));
    bytes.push_back(static_cast<std::uint8_t>(unit>>8U));
   }
   bytes.push_back(0U);bytes.push_back(0U);
  } else {
   pathLength=path.size();
   copied=static_cast<std::size_t>(
       std::min<std::uint64_t>(pathLength,capacity-1U));
   bytes.reserve(copied+1U);
   for(std::size_t i=0;i<copied;++i) {
    const auto c=static_cast<unsigned char>(path[i]);
    if(c<0x20U||c>0x7eU) {error=kErrorInvalidParameter64;return false;}
    bytes.push_back(c);
   }
   bytes.push_back(0U);
  }
 } catch(...) {error=kErrorInvalidParameter64;return false;}
 if(!memory.writeBytes(buffer,bytes)) {error=kErrorInvalidParameter64;return false;}
 const bool truncated=copied<pathLength;
 returned=truncated?capacity:static_cast<std::uint64_t>(copied);
 if(truncated) error=kErrorInsufficientBuffer64;
 return true;
}
}
Win32ApiInstallResult64 registerModuleWin32Apis64(ApiRegistry& registry,
 GuestApiDispatcher64& dispatcher,Memory64& memory,Win32ApiEnvironment64& env,
 GuestModuleManager64& modules,std::uint64_t base) {
 Win32ApiInstallResult64 out{};out.thunkBase=base;
 if(!base||base%stride||base>maxAddress||bytes>maxAddress+1U-base){out.error="Invalid x64 module API thunk range";return out;}
 constexpr std::array<const char*,7> names{"GetModuleHandleA","GetModuleHandleW","GetProcAddress","GetModuleFileNameA","GetModuleFileNameW","LoadLibraryW","FreeLibrary"};
 for(std::size_t i=0;i<names.size();++i){pe::ImportedSymbol s{};s.name=names[i];auto a=base+i*stride;
  if(dispatcher.hasHandler(a)||registry.resolve("kernel32.dll",s).status==ApiLookupStatus::found||
   registry.resolve("kernelbase.dll",s).status==ApiLookupStatus::found){out.error="Duplicate x64 module API";return out;}}
 if(!memory.map(base,static_cast<std::size_t>(bytes),{true,true,false})){out.error="Could not map x64 module API thunks";return out;}
 struct Guard{Memory64& m;std::uint64_t b;bool active{true};~Guard(){if(active)static_cast<void>(m.unmap(b,static_cast<std::size_t>(bytes)));}} guard{memory,base};
 std::vector<std::uint8_t> code(static_cast<std::size_t>(bytes),0x90U);
 for(std::size_t i=0;i<names.size();++i){code[i*stride]=0x0f;code[i*stride+1]=0x0b;}
 if(!memory.writeBytes(base,code)||!memory.protect(base,static_cast<std::size_t>(bytes),{true,false,true})){out.error="Could not initialize x64 module thunks";return out;}
 const std::array<GuestApiHandler64,7> handlers{{
  [&modules,&env](CpuState64& s,Memory64& m){std::string n;std::uint64_t h=0;std::uint32_t e=0;
   if(arg(s,0)!=0U&&!readString(m,arg(s,0),260,n))e=kErrorInvalidParameter64;else static_cast<void>(modules.getModuleHandle(n,h,e));
   if(e) { env.setLastError(e); }
   ret(s,h);
   return true;
  },
  [&modules,&env](CpuState64& s,Memory64& m){std::string n;std::uint64_t h=0;std::uint32_t e=0;
   if(arg(s,0)!=0U&&!readString(m,arg(s,0),260,n,true))e=kErrorInvalidParameter64;else static_cast<void>(modules.getModuleHandle(n,h,e));
   if(e) { env.setLastError(e); }
    ret(s,h);
    return true;
   },
  [&modules,&env](CpuState64& s,Memory64& m){auto h=arg(s,0),p=arg(s,1);pe::ImportedSymbol sym{};std::uint64_t a=0;std::uint32_t e=0;
   if(!p)e=kErrorInvalidParameter64;else if(p<=0xffffU){sym.byOrdinal=true;sym.ordinal=static_cast<std::uint16_t>(p);if(!sym.ordinal)e=kErrorInvalidParameter64;}
   else if(!readString(m,p,1024,sym.name))e=kErrorInvalidParameter64;
   if(!e) { static_cast<void>(modules.getProcAddress(h,sym,a,e)); }
   if(e) { env.setLastError(e); }
   ret(s,a);
   return true;
  },
  [&modules,&env](CpuState64& s,Memory64& m){std::string path;std::uint64_t count=0;std::uint32_t e=0;
   if(!modules.getModuleFileName(arg(s,0),path,e)) { ret(s,0U); env.setLastError(e); return true; }
   if(!writeModulePath(m,arg(s,1),arg(s,2),path,false,count,e)) count=0U;
   if(e) env.setLastError(e);
   ret(s,count);
   return true;
  },
  [&modules,&env](CpuState64& s,Memory64& m){std::string path;std::uint64_t count=0;std::uint32_t e=0;
   if(!modules.getModuleFileName(arg(s,0),path,e)) { ret(s,0U); env.setLastError(e); return true; }
   if(!writeModulePath(m,arg(s,1),arg(s,2),path,true,count,e)) count=0U;
   if(e) env.setLastError(e);
   ret(s,count);
   return true;
  },
  [&modules,&env](CpuState64& s,Memory64& m){std::string path;std::uint64_t handle=0U;std::string error;
   if(!readString(m,arg(s,0),kMaximumModulePathCharacters,path,true) ||
      !modules.loadLibrary(path,handle,error)) {
    env.setLastError(kErrorModuleNotFound64);
    ret(s,0U);
    return true;
   }
   ret(s,handle);
   return true;
  },
  [&modules,&env](CpuState64& s,Memory64&){std::string path;std::uint32_t e=0U;std::string error;
   if(!modules.getModuleFileName(arg(s,0),path,e) ||
      !modules.unloadLibrary(path,error)) {
    env.setLastError(e==0U?kErrorModuleNotFound64:e);
    ret(s,0U);
    return true;
   }
   ret(s,1U);
   return true;
  }
 }};
 const bool had32=registry.hasModule("kernel32.dll"),hadbase=registry.hasModule("kernelbase.dll");
 std::array<bool,7> d{},k{},kb{};
 auto rollback=[&](){for(std::size_t i=0;i<names.size();++i){auto a=base+i*stride;
  if(d[i])static_cast<void>(dispatcher.unregisterHandler(a));
  if(k[i])static_cast<void>(registry.unregisterFunction("kernel32.dll",names[i],a));
  if(kb[i])static_cast<void>(registry.unregisterFunction("kernelbase.dll",names[i],a));}
  if(!had32)static_cast<void>(registry.unregisterModuleIfEmpty("kernel32.dll"));
  if(!hadbase)static_cast<void>(registry.unregisterModuleIfEmpty("kernelbase.dll"));
  static_cast<void>(memory.unmap(base,static_cast<std::size_t>(bytes)));guard.active=false;};
 try{for(std::size_t i=0;i<names.size();++i){auto a=base+i*stride;
  d[i]=dispatcher.registerHandler(a,handlers[i]);if(!d[i])throw 0;
  k[i]=registry.registerFunction("kernel32.dll",names[i],a);if(!k[i])throw 0;
  kb[i]=registry.registerFunction("kernelbase.dll",names[i],a);if(!kb[i])throw 0;}}
 catch(...){rollback();out.error="Could not register x64 module API handlers; changes rolled back";return out;}
 guard.active=false;out.success=true;out.apiCount=names.size();return out;
}
}
