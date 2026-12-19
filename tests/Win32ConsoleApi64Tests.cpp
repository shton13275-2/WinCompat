#include "wincompat/runtime/Win32ConsoleApi64.hpp"
#include "wincompat/runtime/Win32FileApi64.hpp"
#include "wincompat/runtime/Win32FileApi.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <utility>

namespace {
bool expect(bool value,const char* message){if(!value)std::cerr<<"FAIL: "<<message<<'\n';return value;}
std::uint32_t read32(wincompat::cpu::Memory64& m,std::uint64_t p){std::array<std::uint8_t,4U>b{};if(!m.readBytes(p,b))return 0U;return static_cast<std::uint32_t>(b[0])|(static_cast<std::uint32_t>(b[1])<<8U)|(static_cast<std::uint32_t>(b[2])<<16U)|(static_cast<std::uint32_t>(b[3])<<24U);}
}
int main(){
 using namespace wincompat;
 bool ok=true;
 cpu::Memory64 memory(0x20000U);
 runtime::ApiRegistry registry;
 runtime::GuestApiDispatcher64 dispatcher;
 runtime::Win32ApiEnvironment64 env;
 std::string output;
 env.setStandardOutputHandler([&](std::string_view text){output.append(text);});
 constexpr std::uint64_t thunk=0x50004000ULL, fileThunk=0x50005000ULL, stack=0x60000000ULL, exit=0x70000000ULL, data=0x60001000ULL;
 ok &= expect(memory.map(stack,0x2000U,{true,true,false}),"maps guest stack and buffers");
 auto installed=runtime::registerConsoleWin32Apis64(registry,dispatcher,memory,env,thunk);
 ok &= expect(installed.success&&installed.apiCount==runtime::kConsoleWin32Api64Count,"registers console and conversion APIs");
 runtime::VirtualFileSystem fileSystem;
 auto fileInstalled=runtime::registerFileWin32Apis64(registry,dispatcher,memory,env,fileSystem,fileThunk);
 ok &= expect(fileInstalled.success&&fileInstalled.apiCount==runtime::kFileWin32Api64Count,"registers the x64 file API used by CRT stdout");
 const auto invoke=[&](const char* name,const std::array<std::uint64_t,4>& args,std::uint64_t fifth=0U,std::uint64_t sixth=0U){
   pe::ImportedSymbol symbol{};symbol.name=name;const auto found=registry.resolve("kernel32.dll",symbol);
   if(found.status!=runtime::ApiLookupStatus::found)return std::pair<bool,std::uint64_t>{false,0U};
   constexpr std::uint64_t rsp=stack+0x100U;
   if(!memory.write64(rsp,exit)||!memory.write64(rsp+0x28U,fifth)||!memory.write64(rsp+0x30U,sixth))return std::pair<bool,std::uint64_t>{false,0U};
   cpu::CpuState64 state{};state.registers[cpu::registerIndex(cpu::Register64::rsp)]=rsp;
   constexpr std::array<cpu::Register64,4> regs{cpu::Register64::rcx,cpu::Register64::rdx,cpu::Register64::r8,cpu::Register64::r9};
   for(std::size_t i=0;i<4U;++i)state.registers[cpu::registerIndex(regs[i])]=args[i];
   auto dispatched=dispatcher.dispatch(found.guestAddress,state,memory,exit);
   return std::pair<bool,std::uint64_t>{dispatched.success,state.registers[cpu::registerIndex(cpu::Register64::rax)]};
 };
 const std::array<std::uint8_t,5> utf8{'h','i',0xE3,0x81,0x82};
 ok &= expect(memory.writeBytes(data,utf8),"writes UTF-8 input");
 auto required=invoke("MultiByteToWideChar",{65001U,0U,data,5U},0U,0U);
 ok &= expect(required.first&&required.second==3U,"queries UTF-16 output length for UTF-8 input");
 auto converted=invoke("MultiByteToWideChar",{65001U,0U,data,5U},data+0x100U,8U);
 std::array<std::uint8_t,6> wide{};
 ok &= expect(converted.first&&converted.second==3U&&memory.readBytes(data+0x100U,wide)&&wide[0]=='h'&&wide[2]=='i'&&wide[4]==0x42U&&wide[5]==0x30U,"converts UTF-8 into UTF-16LE");
 auto backSize=invoke("WideCharToMultiByte",{65001U,0U,data+0x100U,3U},0U,0U);
 auto back=invoke("WideCharToMultiByte",{65001U,0U,data+0x100U,3U},data+0x200U,16U);
 std::array<std::uint8_t,5> roundtrip{};
 ok &= expect(backSize.first&&backSize.second==5U&&back.first&&back.second==5U&&memory.readBytes(data+0x200U,roundtrip)&&roundtrip==utf8,"round-trips UTF-16LE to UTF-8");
 const std::array<std::uint8_t,4> hello{'o','k','!','\n'};
 ok &= expect(memory.writeBytes(data+0x300U,hello),"writes console test text");
 auto handle=invoke("GetStdHandle",{static_cast<std::uint64_t>(static_cast<std::int64_t>(-11)),0U,0U,0U});
 auto write=invoke("WriteConsoleA",{handle.second,data+0x300U,hello.size(),data+0x400U},0U);
 const auto written=read32(memory,data+0x400U);
 ok &= expect(handle.first&&handle.second==UINT64_MAX-10U&&write.first&&write.second==1U&&written==hello.size()&&output=="ok!\n","captures standard output through WriteConsoleA");
 output.clear();
 auto writeWide=invoke("WriteConsoleW",{handle.second,data+0x100U,3U,data+0x400U},0U);
 const auto wideWritten=read32(memory,data+0x400U);
 ok &= expect(writeWide.first&&writeWide.second==1U&&wideWritten==3U&&output=="hiあ","converts UTF-16 console output to host UTF-8");
 output.clear();
 auto fileWrite=invoke("WriteFile",{handle.second,data+0x300U,hello.size(),data+0x400U},0U);
 const auto fileWritten=read32(memory,data+0x400U);
 ok &= expect(fileWrite.first&&fileWrite.second==1U&&fileWritten==hello.size()&&output=="ok!\\n","routes WriteFile on STD_OUTPUT_HANDLE into the same output sink");
 ok &= expect(memory.unmap(fileThunk,runtime::kFileWin32Api64Count*16U),"unmaps file API thunks");
 for(std::size_t i=0;i<runtime::kFileWin32Api64Count;++i)static_cast<void>(dispatcher.unregisterHandler(fileThunk+i*16U));
 ok &= expect(memory.unmap(thunk,runtime::kConsoleWin32Api64Count*16U),"unmaps console API thunks");
 for(std::size_t i=0;i<runtime::kConsoleWin32Api64Count;++i)static_cast<void>(dispatcher.unregisterHandler(thunk+i*16U));
 ok &= expect(registry.unregisterModule("kernel32.dll")&&registry.unregisterModule("kernelbase.dll"),"cleans up API namespaces");
 ok &= expect(memory.unmap(stack,0x2000U),"unmaps test guest memory");
 return ok?EXIT_SUCCESS:EXIT_FAILURE;
}
