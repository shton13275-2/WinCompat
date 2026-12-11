#include "wincompat/runtime/Win32SystemApi.hpp"
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
using namespace wincompat;
int main(){
 cpu::Memory32 memory(1024U*1024U); cpu::Stack32 stack(memory,0x20000U,0x10000U);
 runtime::ApiRegistry registry; runtime::GuestApiDispatcher dispatcher; runtime::Win32ApiEnvironment env;
 constexpr std::uint32_t code=0x4000U,slot=0x3000U,base=0x6F000000U,out=0x5000U,top=0x30000U;
 const std::array<std::uint8_t,7> bytes{0xFFU,0x15U,0x00U,0x30U,0x00U,0x00U,0x90U};
 if(!memory.map(slot,4U,{true,true,false})||!memory.map(code,7U,{true,true,false})||!memory.writeBytes(code,bytes)||!memory.protect(code,7U,{true,false,true})||!memory.map(out,0x100U,{true,true,false}))return EXIT_FAILURE;
 const auto installed=runtime::registerSystemWin32Apis(registry,dispatcher,memory,env,base);
 if(!installed.success||installed.apiCount!=13U)return EXIT_FAILURE;
 auto call=[&](const char* name,bool hasArg=false,std::uint32_t arg=0U){pe::ImportedSymbol sym{};sym.name=name;auto r=registry.resolve("kernel32.dll",sym);if(r.status!=runtime::ApiLookupStatus::found||!memory.write32(slot,r.guestAddress)||!stack.setStackPointer(top)||(hasArg&&!stack.push32(arg)))return runtime::ExecutionResult{};return runtime::run32WithApiDispatch(memory,stack,code,7U,{},dispatcher);};
 auto r=call("GetVersion");if(!r.completed()||r.state.registers[0]!=0x4A65000AU)return EXIT_FAILURE;
 r=call("GetACP");if(!r.completed()||r.state.registers[0]!=1252U)return EXIT_FAILURE;
 r=call("GetOEMCP");if(!r.completed()||r.state.registers[0]!=437U)return EXIT_FAILURE;
 r=call("EncodePointer",true,0x12345678U);if(!r.completed()||r.state.registers[0]!=0x12345678U)return EXIT_FAILURE;
 r=call("SetErrorMode",true,3U);if(!r.completed()||r.state.registers[0]!=0U)return EXIT_FAILURE;
 r=call("SetErrorMode",true,0U);if(!r.completed()||r.state.registers[0]!=3U)return EXIT_FAILURE;
 r=call("GetSystemInfo",true,out);std::uint32_t page=0;if(!r.completed()||!memory.read32(out+4U,page)||page!=4096U)return EXIT_FAILURE;
 r=call("GetNativeSystemInfo",true,out);if(!r.completed())return EXIT_FAILURE;
 r=call("GetCurrentProcessorNumber");if(!r.completed()||r.state.registers[0]!=0U)return EXIT_FAILURE;
 r=call("DisableThreadLibraryCalls",true,0x400000U);if(!r.completed()||r.state.registers[0]!=1U)return EXIT_FAILURE;
 pe::ImportedSymbol kernelbase{};kernelbase.name="GetSystemInfo";if(registry.resolve("kernelbase.dll",kernelbase).status!=runtime::ApiLookupStatus::found)return EXIT_FAILURE;
 std::cout<<"System Win32 API tests passed.\n";return EXIT_SUCCESS;
}
