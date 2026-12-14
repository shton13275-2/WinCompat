#include "wincompat/runtime/Win32ModuleApi64.hpp"
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
using namespace wincompat;
namespace {
bool check(bool v,const char* s){if(!v)std::cerr<<"FAILED: "<<s<<'\n';return v;}
void set(cpu::CpuState64& s,cpu::Register64 r,std::uint64_t v){s.registers[cpu::registerIndex(r)]=v;}
std::uint64_t get(const cpu::CpuState64& s,cpu::Register64 r){return s.registers[cpu::registerIndex(r)];}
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
 ok&=check(memory.map(stack,0x1000U,{true,true,false}),"map guest stack");
 ok&=check(memory.map(name,0x1000U,{true,true,false}),"map guest string");
 const std::array<std::uint8_t,11> dllName{'n','o','s','u','c','h','.','d','l','l',0U};
 ok&=check(memory.writeBytes(name,dllName),"write module name");
 auto installed=runtime::registerModuleWin32Apis64(registry,dispatcher,memory,env,modules,thunk);
 ok&=check(installed.success&&installed.apiCount==3U,"register three x64 module APIs");
 pe::ImportedSymbol getA{};getA.name="GetModuleHandleA";
 pe::ImportedSymbol getW{};getW.name="GetModuleHandleW";
 pe::ImportedSymbol getProc{};getProc.name="GetProcAddress";
 const auto a=registry.resolve("kernel32.dll",getA);
 const auto w=registry.resolve("kernelbase.dll",getW);
 const auto p=registry.resolve("kernel32.dll",getProc);
 ok&=check(a.status==runtime::ApiLookupStatus::found&&w.status==runtime::ApiLookupStatus::found&&p.status==runtime::ApiLookupStatus::found,"publish APIs through kernel32/kernelbase");
 cpu::CpuState64 state{};
 constexpr std::uint64_t rsp=stack+0x100U;
 ok&=check(memory.write64(rsp,exit),"write return sentinel");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,name);
 auto result=dispatcher.dispatch(a.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==0U&&env.lastError()==runtime::kErrorModuleNotFound64,"GetModuleHandleA returns not-found and sets LastError");
 state={};ok&=check(memory.write64(rsp,exit),"restore return sentinel");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,0U);
 result=dispatcher.dispatch(a.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==0U&&env.lastError()==runtime::kErrorInvalidParameter64,"GetModuleHandleA rejects null input");
 state={};ok&=check(memory.write64(rsp,exit),"restore return sentinel");
 set(state,cpu::Register64::rsp,rsp);set(state,cpu::Register64::rcx,0x12345000U);set(state,cpu::Register64::rdx,0U);
 result=dispatcher.dispatch(p.guestAddress,state,memory,exit);
 ok&=check(result.success&&get(state,cpu::Register64::rax)==0U&&env.lastError()==runtime::kErrorInvalidParameter64,"GetProcAddress rejects null procedure name");
 runtime::Win32ApiInstallResult64 duplicate=runtime::registerModuleWin32Apis64(registry,dispatcher,memory,env,modules,thunk);
 ok&=check(!duplicate.success,"reject duplicate x64 module API registration");
 return ok?EXIT_SUCCESS:EXIT_FAILURE;
}
