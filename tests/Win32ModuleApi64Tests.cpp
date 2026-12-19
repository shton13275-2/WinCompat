#include "wincompat/runtime/Win32ModuleApi64.hpp"
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
using namespace wincompat;
namespace {
bool check(bool v,const char* s){if(!v)std::cerr<<"FAILED: "<<s<<'\n';return v;}
void set(cpu::CpuState64& s,cpu::Register64 r,std::uint64_t v){s.registers[cpu::registerIndex(r)]=v;}
std::uint64_t get(const cpu::CpuState64& s,cpu::Register64 r){return s.registers[cpu::registerIndex(r)];}

constexpr std::size_t kPe=0x80U,kOptional=0x98U,kSection=kOptional+0xF0U;
constexpr std::uint64_t kImageBase=0x0000000140000000ULL;
void u16(std::vector<std::uint8_t>& b,std::size_t o,std::uint16_t v){b[o]=static_cast<std::uint8_t>(v);b[o+1U]=static_cast<std::uint8_t>(v>>8U);}
void u32(std::vector<std::uint8_t>& b,std::size_t o,std::uint32_t v){for(unsigned i=0;i<4U;++i)b[o+i]=static_cast<std::uint8_t>(v>>(i*8U));}
void u64(std::vector<std::uint8_t>& b,std::size_t o,std::uint64_t v){for(unsigned i=0;i<8U;++i)b[o+i]=static_cast<std::uint8_t>(v>>(i*8U));}
std::vector<std::uint8_t> makeDll(){
 std::vector<std::uint8_t> b(0xA00U,0U);b[0]='M';b[1]='Z';u32(b,0x3CU,static_cast<std::uint32_t>(kPe));b[kPe]='P';b[kPe+1U]='E';
 u16(b,kPe+4U,0x8664U);u16(b,kPe+6U,3U);u16(b,kPe+20U,0xF0U);u16(b,kPe+22U,0x2022U);u16(b,kOptional,0x20BU);
 u32(b,kOptional+16U,0U);u64(b,kOptional+24U,kImageBase);u32(b,kOptional+32U,0x1000U);u32(b,kOptional+36U,0x200U);
 u32(b,kOptional+56U,0x4000U);u32(b,kOptional+60U,0x200U);u32(b,kOptional+108U,16U);u32(b,kOptional+112U,0x2000U);
 u32(b,kOptional+116U,0x100U);u32(b,kOptional+152U,0x3000U);u32(b,kOptional+156U,12U);
 const std::string tn=".text";for(std::size_t i=0;i<tn.size();++i)b[kSection+i]=static_cast<std::uint8_t>(tn[i]);
 u32(b,kSection+8U,0x200U);u32(b,kSection+12U,0x1000U);u32(b,kSection+16U,0x200U);u32(b,kSection+20U,0x200U);u32(b,kSection+36U,0x60000020U);
 const auto d=kSection+40U;const std::string dn=".rdata";for(std::size_t i=0;i<dn.size();++i)b[d+i]=static_cast<std::uint8_t>(dn[i]);
 u32(b,d+8U,0x200U);u32(b,d+12U,0x2000U);u32(b,d+16U,0x200U);u32(b,d+20U,0x400U);u32(b,d+36U,0x40000040U);
 u32(b,0x40CU,0x2080U);u32(b,0x410U,1U);u32(b,0x414U,1U);u32(b,0x418U,1U);u32(b,0x41CU,0x2040U);u32(b,0x420U,0x2044U);u32(b,0x424U,0x2048U);
 u32(b,0x440U,0x2100U);u32(b,0x444U,0x2090U);u16(b,0x448U,0U);
 const std::string mn="sample.dll";for(std::size_t i=0;i<mn.size();++i)b[0x480U+i]=static_cast<std::uint8_t>(mn[i]);
 const std::string en="SampleData";for(std::size_t i=0;i<en.size();++i)b[0x490U+i]=static_cast<std::uint8_t>(en[i]);
 const auto r=d+40U;const std::string rn=".reloc";for(std::size_t i=0;i<rn.size();++i)b[r+i]=static_cast<std::uint8_t>(rn[i]);
 u32(b,r+8U,0x200U);u32(b,r+12U,0x3000U);u32(b,r+16U,0x200U);u32(b,r+20U,0x800U);u32(b,r+36U,0x42000040U);
 u32(b,0x800U,0x1000U);u32(b,0x804U,12U);u16(b,0x808U,0xA020U);u16(b,0x80AU,0U);b[0x200U]=0xC3U;return b;
}
bool putFile(runtime::VirtualFileSystem& fs,const std::string& path,const std::vector<std::uint8_t>& bytes){
 std::uint32_t h=0U,e=0U,w=0U;if(!fs.createFile(path,runtime::kGenericWrite,runtime::kCreateAlways,h,e))return false;
 const bool written=fs.writeFile(h,bytes,w,e)&&w==bytes.size();std::uint32_t ce=0U;return fs.closeHandle(h,ce)&&written;
}
}
int main(){
 bool ok=true;
 cpu::Memory64 memory(0x10000U);
 runtime::ApiRegistry registry;
 runtime::GuestApiDispatcher64 dispatcher;
 runtime::Win32ApiEnvironment64 env;
 runtime::VirtualFileSystem vfs(0x10000U);
 runtime::GuestModuleManager64 modules(memory,vfs,registry);
 constexpr std::uint64_t thunk=0x50000000U,stack=0x60000000U,exit=0x70000000U,name=0x61000000U;
 constexpr std::uint64_t wideName=name+0x100U,exportName=name+0x200U;
 constexpr std::uint64_t filenameBuffer=name+0x400U,wideFilenameBuffer=name+0x500U;
 ok&=check(memory.map(stack,0x1000U,{true,true,false}),"map guest stack");
 ok&=check(memory.map(name,0x1000U,{true,true,false}),"map guest string");
 ok&=check(putFile(vfs,"C:/app/sample.dll",makeDll()),"write sample DLL fixture");
 std::uint64_t loadedBase=0U;std::string loadError;
 ok&=check(modules.loadLibrary("C:/app/sample.dll",loadedBase,loadError)&&loadedBase==kImageBase,"load sample DLL for positive API tests");
 const std::array<std::uint8_t,11> dllName{'n','o','s','u','c','h','.','d','l','l',0U};
 ok&=check(memory.writeBytes(name,dllName),"write module name");
 const std::array<std::uint8_t,22> wideDllName{'s',0,'a',0,'m',0,'p',0,'l',0,'e',0,'.',0,'d',0,'l',0,'l',0,0,0};
 const std::array<std::uint8_t,11> sampleExport{'S','a','m','p','l','e','D','a','t','a',0};
 const std::array<std::uint8_t,11> loadedName{'s','a','m','p','l','e','.','d','l','l',0};
 ok&=check(memory.writeBytes(wideName,wideDllName)&&memory.writeBytes(exportName,sampleExport)&&memory.writeBytes(name+0x300U,loadedName),"write positive lookup strings");
 auto installed=runtime::registerModuleWin32Apis64(registry,dispatcher,memory,env,modules,thunk);
 ok&=check(installed.success&&installed.apiCount==7U,"register seven x64 module APIs");
 pe::ImportedSymbol getA{};getA.name="GetModuleHandleA";
 pe::ImportedSymbol getW{};getW.name="GetModuleHandleW";
 pe::ImportedSymbol getProc{};getProc.name="GetProcAddress";
 pe::ImportedSymbol getFileA{};getFileA.name="GetModuleFileNameA";
 pe::ImportedSymbol getFileW{};getFileW.name="GetModuleFileNameW";
 pe::ImportedSymbol loadW{};loadW.name="LoadLibraryW";
 pe::ImportedSymbol freeLibrary{};freeLibrary.name="FreeLibrary";
 const auto a=registry.resolve("kernel32.dll",getA);
 const auto w=registry.resolve("kernelbase.dll",getW);
 const auto p=registry.resolve("kernel32.dll",getProc);
 const auto fileA=registry.resolve("kernel32.dll",getFileA);
 const auto fileW=registry.resolve("kernelbase.dll",getFileW);
 const auto loadLibrary=registry.resolve("kernel32.dll",loadW);
 const auto freeLibraryApi=registry.resolve("kernelbase.dll",freeLibrary);
 ok&=check(a.status==runtime::ApiLookupStatus::found&&w.status==runtime::ApiLookupStatus::found&&p.status==runtime::ApiLookupStatus::found&&fileA.status==runtime::ApiLookupStatus::found&&fileW.status==runtime::ApiLookupStatus::found&&loadLibrary.status==runtime::ApiLookupStatus::found&&freeLibraryApi.status==runtime::ApiLookupStatus::found,"publish APIs through kernel32/kernelbase");
 cpu::CpuState64 state{};
 constexpr std::uint64_t rsp=stack+0x100U;
 ok&=check(memory.write64(rsp,exit),"write return sentinel");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,name);
 auto result=dispatcher.dispatch(a.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==0U&&env.lastError()==runtime::kErrorModuleNotFound64,"GetModuleHandleA returns not-found and sets LastError");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for successful lookup");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,name+0x300U);
 result=dispatcher.dispatch(a.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==loadedBase,"GetModuleHandleA returns loaded DLL base");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for wide lookup");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,wideName);
 result=dispatcher.dispatch(w.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==loadedBase,"GetModuleHandleW returns loaded DLL base");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for named export");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,loadedBase);set(state,cpu::Register64::rdx,exportName);
 result=dispatcher.dispatch(p.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==loadedBase+0x2100U,"GetProcAddress resolves a named export");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for ordinal export");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,loadedBase);set(state,cpu::Register64::rdx,1U);
 result=dispatcher.dispatch(p.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==loadedBase+0x2100U,"GetProcAddress resolves an ordinal export");
 state={};ok&=check(memory.write64(rsp,exit),"restore return sentinel");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,0U);
 result=dispatcher.dispatch(a.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==0U&&env.lastError()==runtime::kErrorModuleNotFound64,"GetModuleHandleA returns null when no main executable is registered");
 state={};ok&=check(memory.write64(rsp,exit),"restore return sentinel");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,0x12345000U);set(state,cpu::Register64::rdx,0U);
 result=dispatcher.dispatch(p.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==0U&&env.lastError()==runtime::kErrorInvalidParameter64,"GetProcAddress rejects null procedure name");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for module filename");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,loadedBase);
 set(state,cpu::Register64::rdx,filenameBuffer);set(state,cpu::Register64::r8,64U);
 result=dispatcher.dispatch(fileA.guestAddress,state,memory,exit);
 std::array<std::uint8_t,18> filenameBytes{};
 const std::array<std::uint8_t,18> expectedFilename{'c',':','/','a','p','p','/','s','a','m','p','l','e','.','d','l','l',0};
 ok&=check(result.success&&get(state,cpu::Register64::rax)==17U&&
           memory.readBytes(filenameBuffer,filenameBytes)&&filenameBytes==expectedFilename,
           "GetModuleFileNameA writes the loaded module's full path");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for wide module filename");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,loadedBase);
 set(state,cpu::Register64::rdx,wideFilenameBuffer);set(state,cpu::Register64::r8,64U);
 result=dispatcher.dispatch(fileW.guestAddress,state,memory,exit);
 std::array<std::uint8_t,36> wideFilenameBytes{};
 bool widePathMatches=memory.readBytes(wideFilenameBuffer,wideFilenameBytes);
 for(std::size_t i=0;i<17U&&widePathMatches;++i)
  widePathMatches=wideFilenameBytes[i*2U]==expectedFilename[i]&&wideFilenameBytes[i*2U+1U]==0U;
 widePathMatches=widePathMatches&&wideFilenameBytes[34U]==0U&&wideFilenameBytes[35U]==0U;
 ok&=check(result.success&&get(state,cpu::Register64::rax)==17U&&widePathMatches,
           "GetModuleFileNameW writes a UTF-16 full path");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for truncated filename");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,loadedBase);
 set(state,cpu::Register64::rdx,filenameBuffer);set(state,cpu::Register64::r8,5U);
 result=dispatcher.dispatch(fileA.guestAddress,state,memory,exit);
 std::array<std::uint8_t,5> shortFilename{};
 const std::array<std::uint8_t,5> expectedShort{'c',':','/','a',0};
 ok&=check(result.success&&get(state,cpu::Register64::rax)==5U&&
           env.lastError()==runtime::kErrorInsufficientBuffer64&&
           memory.readBytes(filenameBuffer,shortFilename)&&shortFilename==expectedShort,
           "GetModuleFileNameA reports a bounded, null-terminated truncated path");
 const std::array<std::uint8_t,36U> fullPathWide{
     'C',0U,':',0U,'/',0U,'a',0U,'p',0U,'p',0U,'/',0U,
     's',0U,'a',0U,'m',0U,'p',0U,'l',0U,'e',0U,'.',0U,
     'd',0U,'l',0U,'l',0U,0U,0U};
 constexpr std::uint64_t loadPathWide=name+0x700U;
 ok&=check(memory.writeBytes(loadPathWide,fullPathWide),"write a wide DLL path for LoadLibraryW");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for LoadLibraryW");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,loadPathWide);
 result=dispatcher.dispatch(loadLibrary.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==loadedBase,
           "LoadLibraryW returns the mapped DLL base");
 state={};ok&=check(memory.write64(rsp,exit),"write return sentinel for FreeLibrary");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,loadedBase);
 result=dispatcher.dispatch(freeLibraryApi.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==1U,
           "FreeLibrary releases a mapped DLL by module handle");
 runtime::Win32ApiInstallResult64 duplicate=runtime::registerModuleWin32Apis64(registry,dispatcher,memory,env,modules,thunk);
 ok&=check(!duplicate.success,"reject duplicate x64 module API registration");
 return ok?EXIT_SUCCESS:EXIT_FAILURE;
}
