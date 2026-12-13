#include "wincompat/runtime/Win32ModuleApi.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {
using namespace wincompat;
constexpr std::size_t kPeOffset=0x80U;
constexpr std::size_t kOptionalOffset=0x98U;
constexpr std::size_t kSectionOffset=kOptionalOffset+0xE0U;
constexpr std::size_t kExportDirectoryOffset=kOptionalOffset+96U;
constexpr std::uint32_t kIat=0x3000U;
constexpr std::uint32_t kCode=0x4000U;
constexpr std::uint32_t kData=0x5000U;
constexpr std::uint32_t kPath=0x5100U;
constexpr std::uint32_t kProcName=0x15200U;
constexpr std::uint32_t kOutput=0x5300U;
constexpr std::uint32_t kModuleThunk=0x7600U;
constexpr std::uint32_t kStackBase=0x8000U;
constexpr std::uint32_t kStackSize=512U;
constexpr std::uint32_t kStackTop=kStackBase+kStackSize;

void writeU16(std::vector<std::uint8_t>& data,std::size_t off,std::uint16_t v){
 data[off]=static_cast<std::uint8_t>(v&0xFFU);
 data[off+1U]=static_cast<std::uint8_t>((v>>8U)&0xFFU);
}
void writeU32(std::vector<std::uint8_t>& data,std::size_t off,std::uint32_t v){
 for(unsigned i=0;i<4U;++i)data[off+i]=static_cast<std::uint8_t>((v>>(i*8U))&0xFFU);
}
void writeText(std::vector<std::uint8_t>& data,std::size_t off,std::string_view v){
 for(std::size_t i=0;i<v.size();++i)data[off+i]=static_cast<std::uint8_t>(v[i]);
 data[off+v.size()]=0U;
}
std::vector<std::uint8_t> makeDll(
 std::string_view importedModule={},std::uint32_t imageBase=0x00600000U,
 std::string_view forwardedExport={}){
 std::vector<std::uint8_t> b(0x600U,0U);
 b[0]='M';b[1]='Z';writeU32(b,0x3CU,static_cast<std::uint32_t>(kPeOffset));
 b[kPeOffset]='P';b[kPeOffset+1U]='E';
 writeU16(b,kPeOffset+4U,0x014CU);writeU16(b,kPeOffset+6U,2U);
 writeU16(b,kPeOffset+20U,0x00E0U);writeU16(b,kPeOffset+22U,0x210FU);
 writeU16(b,kOptionalOffset,0x010BU);
 writeU32(b,kOptionalOffset+16U,0U);
 writeU32(b,kOptionalOffset+28U,imageBase);
 writeU32(b,kOptionalOffset+32U,0x1000U);
 writeU32(b,kOptionalOffset+36U,0x0200U);
 writeU32(b,kOptionalOffset+56U,0x3000U);
 writeU32(b,kOptionalOffset+60U,0x0200U);
 writeU32(b,kOptionalOffset+92U,16U);
 writeU32(b,kExportDirectoryOffset,0x2000U);
 writeU32(b,kExportDirectoryOffset+4U,0x100U);
 const std::string textName=".text",dataName=".rdata";
 writeText(b,kSectionOffset,textName);
 writeU32(b,kSectionOffset+8U,0x0200U);
 writeU32(b,kSectionOffset+12U,0x1000U);
 writeU32(b,kSectionOffset+16U,0x0200U);
 writeU32(b,kSectionOffset+20U,0x0200U);
 writeU32(b,kSectionOffset+36U,0x60000020U);
 const auto second=kSectionOffset+40U;
 writeText(b,second,dataName);
 writeU32(b,second+8U,0x0200U);
 writeU32(b,second+12U,0x2000U);
 writeU32(b,second+16U,0x0200U);
 writeU32(b,second+20U,0x0400U);
 writeU32(b,second+36U,0x40000040U);
 // Export directory at RVA 0x2000 / file offset 0x400.
 writeU32(b,0x40CU,0x2080U);
 writeU32(b,0x410U,1U);
 writeU32(b,0x414U,1U);
 writeU32(b,0x418U,1U);
 writeU32(b,0x41CU,0x2040U);
 writeU32(b,0x420U,0x2044U);
 writeU32(b,0x424U,0x2048U);
 writeU32(b,0x440U,forwardedExport.empty()?0x1000U:0x20B0U);
 writeU32(b,0x444U,0x2090U);
 writeU16(b,0x448U,0U);
 writeText(b,0x480U,"sample.dll");
 writeText(b,0x490U,"SampleFunction");
 if(!forwardedExport.empty()){
  // Forwarder strings must reside inside the export-directory range.
  writeText(b,0x4B0U,forwardedExport);
 }
 if(!importedModule.empty()){
  // Import descriptor: module name, lookup thunk, and IAT.
  writeU32(b,kOptionalOffset+104U,0x2100U);
  writeU32(b,kOptionalOffset+108U,40U);
  writeU32(b,0x500U,0x2160U);
  writeU32(b,0x50CU,0x2140U);
  writeU32(b,0x510U,0x2180U);
  writeText(b,0x540U,importedModule);
  writeU32(b,0x560U,0x21A0U);
  writeU32(b,0x5A0U,0U); // Import-by-name hint.
  writeText(b,0x5A2U,"SampleFunction");
 }
 b[0x200U]=0x90U;
 return b;
}
void setDllEntry(std::vector<std::uint8_t>& image,
                  std::span<const std::uint8_t> code){
 writeU32(image,kOptionalOffset+16U,0x1000U);
 for(std::size_t i=0;i<code.size();++i)image[0x200U+i]=code[i];
}
std::vector<std::uint8_t> makeTelemetryDllMain(){
 std::vector<std::uint8_t> code{
  0x8BU,0x44U,0x24U,0x08U,       // mov eax,[esp+8] (reason)
  0x3DU,0x01U,0x00U,0x00U,0x00U,// cmp eax,DLL_PROCESS_ATTACH
  0x75U,0x0CU,                  // jnz detach block
  0xB8U,0x01U,0x00U,0x00U,0x00U,// mov eax,1
  0xA3U,0x00U,0x54U,0x00U,0x00U,// mov [attach flag],eax
  0xEBU,0x0AU,                  // jmp return block
  0xB8U,0x01U,0x00U,0x00U,0x00U,// mov eax,1
  0xA3U,0x04U,0x54U,0x00U,0x00U,// mov [detach flag],eax
  0xB8U,0x01U,0x00U,0x00U,0x00U,// mov eax,1
  0xC2U,0x0CU,0x00U             // ret 12
 };
 return code;
}
bool expect(bool v,const char* label){
 if(!v)std::cerr<<"FAILED: "<<label<<'\n';
 return v;
}
std::uint32_t reg(const cpu::CpuState32& s,cpu::Register32 r){
 return s.registers[static_cast<std::size_t>(r)];
}
bool prepare(cpu::Memory32& m){
 const std::array<std::uint8_t,7> c{0xFFU,0x15U,0x00U,0x30U,0x00U,0x00U,0x90U};
 return m.map(kIat,4U,{true,true,false})&&
  m.map(kCode,static_cast<std::uint32_t>(c.size()),{true,true,false})&&
  m.map(kData,0x1000U,{true,true,false})&&
  m.map(0x15000U,0x1000U,{true,true,false})&&m.writeBytes(kCode,c)&&
  m.protect(kCode,static_cast<std::uint32_t>(c.size()),{true,false,true});
}
std::uint32_t resolve(const runtime::ApiRegistry& r,std::string_view name){
 pe::ImportedSymbol s{};s.name=std::string(name);
 const auto out=r.resolve("kernel32.dll",s);
 return out.status==runtime::ApiLookupStatus::found?out.guestAddress:0U;
}
bool setIat(cpu::Memory32& m,std::uint32_t target){
 return m.protect(kIat,4U,{true,true,false})&&m.write32(kIat,target)&&
  m.protect(kIat,4U,{true,false,false});
}
cpu::ExecutionResult invoke(cpu::Memory32& m,cpu::Stack32& st,
 const runtime::GuestApiDispatcher& d,std::uint32_t thunk,
 const std::vector<std::uint32_t>& args={}){
 if(!setIat(m,thunk)||!st.setStackPointer(kStackTop)){
  cpu::ExecutionResult x{};x.reason=cpu::StopReason::invalidState;return x;
 }
 for(auto i=args.rbegin();i!=args.rend();++i)if(!st.push32(*i)){
  cpu::ExecutionResult x{};x.reason=cpu::StopReason::stackFault;return x;
 }
 return runtime::run32WithApiDispatch(m,st,kCode,7U,{},d);
}
}
int main(){
 bool ok=true;
 cpu::Memory32 memory(2U*1024U*1024U);
 cpu::Stack32 stack(memory,kStackBase,kStackSize);
 runtime::ApiRegistry registry;runtime::GuestApiDispatcher dispatcher;
 runtime::Win32ApiEnvironment environment(21U,22U);
 runtime::VirtualFileSystem vfs(1024U*1024U);
 runtime::GuestModuleManager modules(memory,vfs,registry);

 ok&=expect(stack.valid()&&prepare(memory),"creates test guest memory");
 const auto module=makeDll();
 std::uint32_t fileHandle=0U,error=0U;
 ok&=expect(vfs.createFile("C:\\Apps\\Sample.dll",
  runtime::kGenericRead|runtime::kGenericWrite,runtime::kCreateAlways,
  fileHandle,error),"creates virtual DLL file");
 std::uint32_t bytesWritten=0U;
 ok&=expect(vfs.writeFile(fileHandle,module,bytesWritten,error)&&
  bytesWritten==module.size(),"stores the PE32 DLL in the virtual filesystem");
 ok&=expect(vfs.closeHandle(fileHandle,error),"closes the setup file handle");

 const auto apis=runtime::registerModuleWin32Apis(
  registry,dispatcher,memory,environment,modules,kModuleThunk);
 ok&=expect(apis.success&&apis.apiCount==10U,"installs ten module APIs");
 const auto load=resolve(registry,"LoadLibraryA");
 const auto getModule=resolve(registry,"GetModuleHandleA");
 const auto loadW=resolve(registry,"LoadLibraryW");
 const auto getModuleW=resolve(registry,"GetModuleHandleW");
 const auto getProc=resolve(registry,"GetProcAddress");
 const auto getFileName=resolve(registry,"GetModuleFileNameA");
 const auto getFileNameW=resolve(registry,"GetModuleFileNameW");
 const auto freeLibrary=resolve(registry,"FreeLibrary");
 const auto getModuleExA=resolve(registry,"GetModuleHandleExA");
 const auto getModuleExW=resolve(registry,"GetModuleHandleExW");
 ok&=expect(load&&getModule&&loadW&&getModuleW&&getProc&&getFileName&&getFileNameW&&freeLibrary&&getModuleExA&&getModuleExW,
  "registers all module APIs in kernel32");


 cpu::ExecutionResult result{};
 const char kernel32Name[]="kernel32.dll";
 const auto kernel32Bytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(kernel32Name),sizeof(kernel32Name));
 ok&=expect(memory.writeBytes(kPath,kernel32Bytes),"writes built-in module name");
 result=invoke(memory,stack,dispatcher,getModule,{kPath});
 const auto kernel32Handle=reg(result.state,cpu::Register32::eax);
 ok&=expect(result.completed()&&kernel32Handle==0x7FFB0000U,
  "GetModuleHandleA returns the built-in kernel32 module handle");

 // Wide module names are decoded from guest UTF-16 before VFS lookup.
 const char16_t wideKernel32[] = u"kernel32.dll";
 for (std::size_t i=0U;i<sizeof(wideKernel32)/sizeof(wideKernel32[0]);++i) {
  ok&=expect(memory.write8(kPath+static_cast<std::uint32_t>(i*2U),
                           static_cast<std::uint8_t>(wideKernel32[i]&0xFFU))&&
             memory.write8(kPath+static_cast<std::uint32_t>(i*2U)+1U,
                           static_cast<std::uint8_t>((wideKernel32[i]>>8U)&0xFFU)),
             "writes UTF-16 built-in module name");
 }
 result=invoke(memory,stack,dispatcher,getModuleW,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0x7FFB0000U,
            "GetModuleHandleW resolves the built-in kernel32 module");
 const char apiName[]="LoadLibraryA";
 const auto apiNameBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(apiName),sizeof(apiName));
 ok&=expect(memory.writeBytes(kProcName,apiNameBytes),
  "writes a built-in API name for GetProcAddress");
 result=invoke(memory,stack,dispatcher,getProc,{kernel32Handle,kProcName});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==load,
  "GetProcAddress resolves built-in kernel32 exports");
 ok&=expect(memory.writeBytes(kPath,kernel32Bytes),
  "restores the ANSI built-in module name before LoadLibraryA");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==kernel32Handle,
  "LoadLibraryA returns the built-in kernel32 module handle");

 const char dllPath[]="C:\\Apps\\Sample.dll";
 const auto dllPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(dllPath),sizeof(dllPath));
 ok&=expect(memory.writeBytes(kPath,dllPathBytes),"writes DLL path for guest");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 const auto base=reg(result.state,cpu::Register32::eax);
 ok&=expect(result.completed()&&base==0x00600000U,
  "LoadLibraryA maps the PE32 DLL at its preferred ImageBase");
 const char16_t wideDllPath[] = u"C:\\Apps\\Sample.dll";
 for (std::size_t i=0U;i<sizeof(wideDllPath)/sizeof(wideDllPath[0]);++i) {
  ok&=expect(memory.write8(kPath+static_cast<std::uint32_t>(i*2U),
                           static_cast<std::uint8_t>(wideDllPath[i]&0xFFU))&&
             memory.write8(kPath+static_cast<std::uint32_t>(i*2U)+1U,
                           static_cast<std::uint8_t>((wideDllPath[i]>>8U)&0xFFU)),
             "writes UTF-16 DLL path");
 }
 result=invoke(memory,stack,dispatcher,loadW,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==base,
            "LoadLibraryW resolves an already loaded DLL by UTF-16 path");
 ok&=expect(memory.writeBytes(kPath,dllPathBytes),
            "restores the ANSI DLL path before the repeated LoadLibraryA call");

 ok&=expect(modules.loadedModuleCount()==1U&&
  memory.canExecute(base+0x1000U,1U),
  "tracks the loaded module and executable section");

 result=invoke(memory,stack,dispatcher,load,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==base&&
  modules.loadedModuleCount()==1U,
  "LoadLibraryA returns an existing module without mapping it twice");

 const char baseName[]="sample.dll";
 const auto baseBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(baseName),sizeof(baseName));
 ok&=expect(memory.writeBytes(kPath,baseBytes),"writes module base name");
 result=invoke(memory,stack,dispatcher,getModule,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==base,
  "GetModuleHandleA finds the loaded module by base name");

 const char functionName[]="SampleFunction";
 const auto functionBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(functionName),sizeof(functionName));
 ok&=expect(memory.writeBytes(kProcName,functionBytes),
  "writes exported function name");
 result=invoke(memory,stack,dispatcher,getProc,{base,kProcName});
 const auto byName=reg(result.state,cpu::Register32::eax);
 ok&=expect(result.completed()&&byName==base+0x1000U&&
  memory.canExecute(byName,1U),
  "GetProcAddress resolves an exported function by name");

 result=invoke(memory,stack,dispatcher,getProc,{base,1U});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==byName,
  "GetProcAddress resolves an exported function by ordinal");

 result=invoke(memory,stack,dispatcher,getProc,{base,2U});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
  environment.lastError()==runtime::kErrorProcedureNotFound,
  "GetProcAddress rejects an unknown ordinal");

 result=invoke(memory,stack,dispatcher,getFileName,{base,kOutput,128U});
 ok&=expect(result.completed()&&
  reg(result.state,cpu::Register32::eax)==std::string("c:/apps/sample.dll").size(),
  "GetModuleFileNameA returns the normalized virtual path length");
 std::array<std::uint8_t,32> pathBuffer{};
 ok&=expect(memory.readBytes(kOutput,pathBuffer)&&
  std::string(reinterpret_cast<const char*>(pathBuffer.data()))=="c:/apps/sample.dll",
  "GetModuleFileNameA writes a null-terminated guest path");

 result=invoke(memory,stack,dispatcher,getFileNameW,{base,kOutput,128U});
 ok&=expect(result.completed()&&
  reg(result.state,cpu::Register32::eax)==std::string("c:/apps/sample.dll").size(),
  "GetModuleFileNameW returns the UTF-16 path length");
 std::array<std::uint8_t,64> widePathBuffer{};
 ok&=expect(memory.readBytes(kOutput,widePathBuffer)&&
  widePathBuffer[0]=='c'&&widePathBuffer[2]==':'&&
  widePathBuffer[4]=='/'&&widePathBuffer[6]=='a'&&
  widePathBuffer[widePathBuffer.size()-1U]==0U,
  "GetModuleFileNameW writes a null-terminated UTF-16 guest path");

 result=invoke(memory,stack,dispatcher,getFileNameW,{base,kOutput,4U});
 std::uint8_t wideTerminatorLow=1U,wideTerminatorHigh=1U;
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==4U&&
  environment.lastError()==runtime::kErrorInsufficientBuffer&&
  memory.read8(kOutput+6U,wideTerminatorLow)&&
  memory.read8(kOutput+7U,wideTerminatorHigh)&&
  wideTerminatorLow==0U&&wideTerminatorHigh==0U,
  "GetModuleFileNameW reports truncation and terminates the short buffer");

 result=invoke(memory,stack,dispatcher,getModule,{0U});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U,
  "GetModuleHandleA rejects a null name when no main-module handle is configured");

 result=invoke(memory,stack,dispatcher,load,{0xDEAD0000U});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
  environment.lastError()==runtime::kWin32ErrorInvalidParameter,
  "LoadLibraryA rejects an inaccessible guest path");


 // Automatic dependency loading also supports a circular import graph.
 const auto addVirtualDll = [&vfs](const char* path,
                                  const std::vector<std::uint8_t>& image) {
  std::uint32_t handle=0U,writeError=0U,written=0U;
  if(!vfs.createFile(path,runtime::kGenericRead|runtime::kGenericWrite,
                     runtime::kCreateAlways,handle,writeError))return false;
  const bool stored=vfs.writeFile(handle,image,written,writeError)&&
                    written==image.size();
  const bool closed=vfs.closeHandle(handle,writeError);
  return stored&&closed;
 };
 const auto parentImage=makeDll("dep.dll",0x00800000U);
 const auto dependencyImage=makeDll("parent.dll",0x00700000U);
 ok&=expect(addVirtualDll("C:\\Apps\\Parent.dll",parentImage)&&
            addVirtualDll("C:\\Apps\\Dep.dll",dependencyImage),
            "stores parent and dependency DLLs in the same virtual folder");
 const char parentPath[]="C:\\Apps\\Parent.dll";
 const auto parentPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(parentPath),sizeof(parentPath));
 ok&=expect(memory.writeBytes(kPath,parentPathBytes),
            "writes the parent DLL path into guest memory");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 const auto parentBase=reg(result.state,cpu::Register32::eax);
 ok&=expect(result.completed()&&parentBase==0x00800000U,
            "loads a parent DLL with an imported dependency");
 std::uint32_t dependencyBase=0U;
 ok&=expect(modules.getModuleHandle("dep.dll",dependencyBase,error)&&
            dependencyBase==0x00700000U,
            "automatically loads a dependency beside its parent DLL");
 std::uint32_t dependencyImport=0U;
 ok&=expect(memory.read32(parentBase+0x2180U,dependencyImport)&&
            dependencyImport==dependencyBase+0x1000U,
            "binds the parent IAT to the dependency's exported function");
 ok&=expect(modules.loadedModuleCount()==3U,
            "loads each DLL in the circular dependency graph only once");

 const auto missingImage=makeDll("missing.dll",0x00900000U);
 ok&=expect(addVirtualDll("C:\\Apps\\MissingParent.dll",missingImage),
            "stores a DLL whose dependency is absent");
 const char missingPath[]="C:\\Apps\\MissingParent.dll";
 const auto missingPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(missingPath),sizeof(missingPath));
 ok&=expect(memory.writeBytes(kPath,missingPathBytes),
            "writes the missing-dependency DLL path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorModuleNotFound,
            "reports a missing dependency without returning a module handle");
 ok&=expect(modules.loadedModuleCount()==3U&&
            !memory.canExecute(0x00901000U,1U),
            "rolls back the parent mapping when dependency loading fails");


 // Named and ordinal forwarded exports resolve to the final DLL address.
 const auto forwardingTargetImage=makeDll("",0x00B00000U);
 const auto forwarderImage=makeDll(
  "",0x00A00000U,"ForwardTarget.SampleFunction");
 ok&=expect(addVirtualDll("C:\\Apps\\ForwardTarget.dll",
                          forwardingTargetImage)&&
            addVirtualDll("C:\\Apps\\Forwarder.dll",forwarderImage),
            "stores a DLL and its named forwarder");
 const char forwarderPath[]="C:\\Apps\\Forwarder.dll";
 const auto forwarderPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(forwarderPath),sizeof(forwarderPath));
 ok&=expect(memory.writeBytes(kPath,forwarderPathBytes),
            "writes the forwarding DLL path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 const auto forwarderBase=reg(result.state,cpu::Register32::eax);
 ok&=expect(result.completed()&&forwarderBase==0x00A00000U,
            "loads a DLL with a forwarded export");
 std::uint32_t forwardTargetBase=0U;
 ok&=expect(modules.getModuleHandle(
                "ForwardTarget.dll",forwardTargetBase,error)&&
            forwardTargetBase==0x00B00000U,
            "automatically loads the DLL referenced by a forwarder");
 const char forwardedName[]="SampleFunction";
 const auto forwardedNameBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(forwardedName),sizeof(forwardedName));
 ok&=expect(memory.writeBytes(kProcName,forwardedNameBytes),
            "writes the forwarded export name");
 result=invoke(memory,stack,dispatcher,getProc,{forwarderBase,kProcName});
 ok&=expect(result.completed()&&
            reg(result.state,cpu::Register32::eax)==forwardTargetBase+0x1000U,
            "GetProcAddress resolves a forwarded export by name");
 result=invoke(memory,stack,dispatcher,getProc,{forwarderBase,1U});
 ok&=expect(result.completed()&&
            reg(result.state,cpu::Register32::eax)==forwardTargetBase+0x1000U,
            "GetProcAddress resolves a forwarded export by ordinal");

 // Forwarding can chain through a named export and then an ordinal export.
 const auto chainTargetImage=makeDll("",0x00E00000U);
 const auto chainMiddleImage=makeDll(
  "",0x00D00000U,"ChainTarget.#1");
 const auto chainEntryImage=makeDll(
  "",0x00C00000U,"ChainMiddle.SampleFunction");
 ok&=expect(addVirtualDll("C:\\Apps\\ChainTarget.dll",chainTargetImage)&&
            addVirtualDll("C:\\Apps\\ChainMiddle.dll",chainMiddleImage)&&
            addVirtualDll("C:\\Apps\\ChainEntry.dll",chainEntryImage),
            "stores a chain of forwarded exports");
 const char chainPath[]="C:\\Apps\\ChainEntry.dll";
 const auto chainPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(chainPath),sizeof(chainPath));
 ok&=expect(memory.writeBytes(kPath,chainPathBytes),
            "writes the forwarding-chain DLL path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 const auto chainBase=reg(result.state,cpu::Register32::eax);
 ok&=expect(result.completed()&&chainBase==0x00C00000U,
            "loads a two-hop forwarding chain");
 std::uint32_t chainTargetBase=0U;
 ok&=expect(modules.getModuleHandle(
                "ChainTarget.dll",chainTargetBase,error)&&
            chainTargetBase==0x00E00000U,
            "loads the final module in the forwarding chain");
 result=invoke(memory,stack,dispatcher,getProc,{chainBase,kProcName});
 ok&=expect(result.completed()&&
            reg(result.state,cpu::Register32::eax)==chainTargetBase+0x1000U,
            "resolves a named-to-ordinal forwarding chain");

 // Import binding must write the final address for a forwarded export.
 const auto forwardingImporterImage=makeDll(
  "Forwarder.dll",0x00F00000U);
 ok&=expect(addVirtualDll(
                "C:\\Apps\\ForwardImport.dll",
                forwardingImporterImage),
            "stores a DLL importing a forwarded symbol");
 const char forwardingImportPath[]="C:\\Apps\\ForwardImport.dll";
 const auto forwardingImportPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(forwardingImportPath),
  sizeof(forwardingImportPath));
 ok&=expect(memory.writeBytes(kPath,forwardingImportPathBytes),
            "writes the forwarded-import DLL path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 const auto forwardingImporterBase=reg(
  result.state,cpu::Register32::eax);
 std::uint32_t forwardedIatAddress=0U;
 ok&=expect(result.completed()&&
            forwardingImporterBase==0x00F00000U&&
            memory.read32(forwardingImporterBase+0x2180U,
                          forwardedIatAddress)&&
            forwardedIatAddress==forwardTargetBase+0x1000U,
            "binds an imported forwarded export to its final address");

 // A nonzero PE entry point requires an explicit, bounded execution context.
 const std::array<std::uint8_t,8> successEntry{
  0xB8U,0x01U,0x00U,0x00U,0x00U,0xC2U,0x0CU,0x00U
 };
 auto noContextImage=makeDll("",0x01300000U);
 setDllEntry(noContextImage,successEntry);
 ok&=expect(addVirtualDll(
                "C:\\Apps\\NoEntryContext.dll",noContextImage),
            "stores a DLL with a DllMain entry point");
 const char noContextPath[]="C:\\Apps\\NoEntryContext.dll";
 const auto noContextPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(noContextPath),
  sizeof(noContextPath));
 ok&=expect(memory.writeBytes(kPath,noContextPathBytes),
            "writes the DLL path without an entry execution context");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorDllInitFailed&&
            modules.loadedModuleCount()==9U&&
            !memory.canExecute(0x01301000U,1U),
            "rejects DllMain without an execution context and rolls back");

 ok&=expect(modules.configureDllEntryExecution(stack,dispatcher,50000U),
            "configures bounded DllMain execution on the guest stack");

 // A dependency accepts PROCESS_ATTACH, then its importer rejects it.
 // The loader must send PROCESS_DETACH to the dependency before rollback.
 auto telemetryDependency=makeDll("",0x01400000U);
 const auto telemetryCode=makeTelemetryDllMain();
 setDllEntry(telemetryDependency,telemetryCode);
 auto rejectingParent=makeDll("AttachDependency.dll",0x01500000U);
 const std::array<std::uint8_t,5> rejectEntry{
  0x31U,0xC0U,0xC2U,0x0CU,0x00U // xor eax,eax; ret 12
 };
 setDllEntry(rejectingParent,rejectEntry);
 ok&=expect(addVirtualDll(
                "C:\\Apps\\AttachDependency.dll",telemetryDependency)&&
            addVirtualDll(
                "C:\\Apps\\AttachParent.dll",rejectingParent),
            "stores a dependency with attach/detach tracking and a rejecting parent");
 const char attachParentPath[]="C:\\Apps\\AttachParent.dll";
 const auto attachParentPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(attachParentPath),
  sizeof(attachParentPath));
 ok&=expect(memory.writeBytes(kPath,attachParentPathBytes),
            "writes the DllMain rollback test path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 std::uint32_t attachFlag=0U,detachFlag=0U;
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorDllInitFailed,
            "fails LoadLibraryA when the parent DllMain rejects PROCESS_ATTACH");
 ok&=expect(memory.read32(0x5400U,attachFlag)&&attachFlag==1U&&
            memory.read32(0x5404U,detachFlag)&&detachFlag==1U,
            "runs dependency PROCESS_ATTACH and compensating PROCESS_DETACH");
 ok&=expect(modules.loadedModuleCount()==9U&&
            !memory.canExecute(0x01401000U,1U)&&
            !memory.canExecute(0x01501000U,1U)&&
            stack.stackPointer()==kStackTop,
            "rolls back both DLL mappings and restores the guest stack");

 // A forwarding cycle and a missing forwarder target must fail atomically.
 const auto cycleAImage=makeDll(
  "",0x01000000U,"CycleB.SampleFunction");
 const auto cycleBImage=makeDll(
  "",0x01100000U,"CycleA.SampleFunction");
 ok&=expect(addVirtualDll("C:\\Apps\\CycleA.dll",cycleAImage)&&
            addVirtualDll("C:\\Apps\\CycleB.dll",cycleBImage),
            "stores a cyclic forwarding pair");
 const char cyclePath[]="C:\\Apps\\CycleA.dll";
 const auto cyclePathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(cyclePath),sizeof(cyclePath));
 ok&=expect(memory.writeBytes(kPath,cyclePathBytes),
            "writes the cyclic forwarder path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorProcedureNotFound,
            "rejects a forwarded-export cycle");
 ok&=expect(modules.loadedModuleCount()==9U&&
            !memory.canExecute(0x01001000U,1U)&&
            !memory.canExecute(0x01101000U,1U),
            "rolls back all DLLs in a forwarding cycle");

 const auto missingForwardImage=makeDll(
  "",0x01200000U,"AbsentTarget.SampleFunction");
 ok&=expect(addVirtualDll(
                "C:\\Apps\\MissingForward.dll",missingForwardImage),
            "stores a DLL with a missing forwarder target");
 const char missingForwardPath[]="C:\\Apps\\MissingForward.dll";
 const auto missingForwardPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(missingForwardPath),
  sizeof(missingForwardPath));
 ok&=expect(memory.writeBytes(kPath,missingForwardPathBytes),
            "writes the missing forwarder path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorModuleNotFound,
            "reports a missing forwarded-export module");
 ok&=expect(modules.loadedModuleCount()==9U&&
            !memory.canExecute(0x01201000U,1U),
            "rolls back a DLL when its forwarded target is absent");

 // Successful unload must run PROCESS_DETACH before unmapping the DLL.
 ok&=expect(memory.write32(0x5400U,0U)&&memory.write32(0x5404U,0U),
            "clears the DllMain telemetry flags before the unload test");
 auto detachTelemetry=makeDll("",0x01600000U);
 setDllEntry(detachTelemetry,telemetryCode);
 ok&=expect(addVirtualDll("C:\\Apps\\DetachTelemetry.dll",detachTelemetry),
            "stores a DLL for the normal unload callback test");
 const char detachPath[]="C:\\Apps\\DetachTelemetry.dll";
 const auto detachPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(detachPath),sizeof(detachPath));
 ok&=expect(memory.writeBytes(kPath,detachPathBytes),
            "writes the normal unload test path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 const auto detachBase=reg(result.state,cpu::Register32::eax);

 ok&=expect(result.completed()&&detachBase==0x01600000U&&
            memory.read32(0x5400U,attachFlag)&&attachFlag==1U&&
            memory.read32(0x5404U,detachFlag)&&detachFlag==0U,
            "runs PROCESS_ATTACH for a DLL that will later unload normally");
 result=invoke(memory,stack,dispatcher,freeLibrary,{detachBase});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            memory.read32(0x5404U,detachFlag)&&detachFlag==1U&&
            modules.loadedModuleCount()==9U&&
            !memory.canExecute(detachBase+0x1000U,1U),
            "runs PROCESS_DETACH and unmaps the released DLL");

 // Built-in modules remain permanent pseudo handles; unknown handles fail.
 result=invoke(memory,stack,dispatcher,freeLibrary,{0x7FFB0000U});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U,
            "FreeLibrary accepts the built-in kernel32 pseudo handle");
 result=invoke(memory,stack,dispatcher,freeLibrary,{0xDEAD0000U});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorInvalidHandle,
            "FreeLibrary rejects an unknown module handle");

 // ANSI, UTF-16, and repeated ANSI loads each hold an independent reference.
 result=invoke(memory,stack,dispatcher,freeLibrary,{base});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==9U&&memory.canExecute(base+0x1000U,1U),
            "the first FreeLibrary leaves two DLL references mapped");
 result=invoke(memory,stack,dispatcher,freeLibrary,{base});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==9U&&memory.canExecute(base+0x1000U,1U),
            "the second FreeLibrary leaves the final DLL reference mapped");
 result=invoke(memory,stack,dispatcher,freeLibrary,{base});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==8U&&!memory.canExecute(base+0x1000U,1U),
            "the final FreeLibrary reference unloads the DLL");
 result=invoke(memory,stack,dispatcher,freeLibrary,{base});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorInvalidHandle&&
            modules.loadedModuleCount()==8U,
            "FreeLibrary rejects a handle after its module was unloaded");

 // Circular dependency collection must work after the root is released.
 result=invoke(memory,stack,dispatcher,freeLibrary,{parentBase});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==6U&&
            !memory.canExecute(parentBase+0x1000U,1U)&&
            !memory.canExecute(dependencyBase+0x1000U,1U),
            "releases an unreachable circular dependency graph together");

 // A forwarder target remains alive while another live module imports it.
 result=invoke(memory,stack,dispatcher,freeLibrary,{forwarderBase});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==6U&&
            memory.canExecute(forwarderBase+0x1000U,1U),
            "keeps a dependency reachable from another loaded root");
 result=invoke(memory,stack,dispatcher,freeLibrary,{chainBase});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==3U&&
            !memory.canExecute(chainBase+0x1000U,1U)&&
            !memory.canExecute(chainTargetBase+0x1000U,1U),
            "unloads a complete forwarded-export dependency chain");
 result=invoke(memory,stack,dispatcher,freeLibrary,{forwardingImporterBase});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==0U&&
            !memory.canExecute(forwardingImporterBase+0x1000U,1U)&&
            !memory.canExecute(forwarderBase+0x1000U,1U)&&
            !memory.canExecute(forwardTargetBase+0x1000U,1U),
            "unloads the final importer and its now-unreachable forwarder graph");

 // A DllMain in one DLL can CALL a function in its imported dependency.
 ok&=expect(memory.write32(0x5400U,0U)&&memory.write32(0x5404U,0U)&&
            memory.write32(0x5500U,0U),
            "clears flags before the cross-DLL execution test");
 auto crossDependency=makeDll("",0x01700000U);
 writeU32(crossDependency,0x440U,0x1040U); // Export SampleFunction at RVA 0x1040.
 const std::array<std::uint8_t,11> dependencyFunction{
  0xB8U,0x01U,0x00U,0x00U,0x00U, // mov eax,1
  0xA3U,0x00U,0x55U,0x00U,0x00U, // mov [0x5500],eax
  0xC3U
 };
 setDllEntry(crossDependency,telemetryCode);
 // Keep the exported body beyond the DllMain telemetry routine.
 for(std::size_t i=0U;i<dependencyFunction.size();++i)
  crossDependency[0x240U+i]=dependencyFunction[i];
 auto crossParent=makeDll("CrossDependency.dll",0x01800000U);
 const std::array<std::uint8_t,9> crossParentEntry{
  0xFFU,0x15U,0x80U,0x21U,0x80U,0x01U, // call dword ptr [0x01802180]
  0xC2U,0x0CU,0x00U                    // ret 12, preserve dependency EAX
 };
 setDllEntry(crossParent,crossParentEntry);
 ok&=expect(addVirtualDll(
                "C:\\Apps\\CrossDependency.dll",crossDependency)&&
            addVirtualDll(
                "C:\\Apps\\CrossParent.dll",crossParent),
            "stores a dependency function and its importing parent DLL");
 const char crossParentPath[]="C:\\Apps\\CrossParent.dll";
 const auto crossParentPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(crossParentPath),sizeof(crossParentPath));
 ok&=expect(memory.writeBytes(kPath,crossParentPathBytes),
            "writes the cross-DLL parent path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 const auto crossParentBase=reg(result.state,cpu::Register32::eax);
 std::uint32_t crossDependencyBase=0U,crossCallFlag=0U;
 ok&=expect(result.completed(),
            "LoadLibraryA dispatcher call completes in cross-DLL test");
 ok&=expect(crossParentBase==0x01800000U,
            "parent DLL DllMain accepts the cross-DLL function call");
 const bool foundCrossDependency=modules.getModuleHandle(
     "CrossDependency.dll",crossDependencyBase,error);
 ok&=expect(foundCrossDependency&&crossDependencyBase==0x01700000U,
            "dependency remains mapped while parent is loaded");
 const bool readCrossCallFlag=memory.read32(0x5500U,crossCallFlag);
 ok&=expect(readCrossCallFlag&&crossCallFlag==1U,
            "dependency export executes when called from parent DllMain");
 if(crossParentBase!=0U) {
  result=invoke(memory,stack,dispatcher,freeLibrary,{crossParentBase});
  ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U,
             "FreeLibrary accepts cross-DLL parent handle");
  ok&=expect(modules.loadedModuleCount()==0U&&
             !memory.canExecute(crossParentBase+0x1000U,1U)&&
             !memory.canExecute(crossDependencyBase+0x1020U,1U),
             "detaches and unmaps both cross-DLL modules");
 }

 // Exercise GetModuleHandleEx against a fresh module so reference-count
 // assertions are isolated from the dependency-graph tests above.
 const auto handleExImage=makeDll("",0x01900000U);
 ok&=expect(addVirtualDll("C:\\Apps\\HandleEx.dll",handleExImage),
            "stores a DLL for GetModuleHandleEx behavior tests");
 const char handleExPath[]="C:\\Apps\\HandleEx.dll";
 const auto handleExPathBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(handleExPath),sizeof(handleExPath));
 ok&=expect(memory.writeBytes(kPath,handleExPathBytes),
            "writes the GetModuleHandleEx DLL path");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 std::uint32_t handleExBase=reg(result.state,cpu::Register32::eax);
 ok&=expect(result.completed()&&handleExBase==0x01900000U,
            "loads the GetModuleHandleEx test module");
 const char handleExName[]="HandleEx.dll";
 const auto handleExNameBytes=std::span<const std::uint8_t>(
  reinterpret_cast<const std::uint8_t*>(handleExName),sizeof(handleExName));
 ok&=expect(memory.writeBytes(kPath,handleExNameBytes),
            "writes the ANSI module name for GetModuleHandleEx");
 result=invoke(memory,stack,dispatcher,getModuleExA,{0U,kPath,kOutput});
 std::uint32_t returnedHandle=0U;
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            memory.read32(kOutput,returnedHandle)&&returnedHandle==handleExBase,
            "GetModuleHandleExA resolves by name and returns the module handle");
 const char16_t handleExWideName[]=u"HandleEx.dll";
 for(std::size_t i=0U;i<sizeof(handleExWideName)/sizeof(handleExWideName[0]);++i) {
  ok&=expect(memory.write8(kPath+static_cast<std::uint32_t>(i*2U),
                           static_cast<std::uint8_t>(handleExWideName[i]&0xFFU))&&
             memory.write8(kPath+static_cast<std::uint32_t>(i*2U)+1U,
                           static_cast<std::uint8_t>(handleExWideName[i]>>8U)),
             "writes the UTF-16 module name for GetModuleHandleExW");
 }
 result=invoke(memory,stack,dispatcher,getModuleExW,{2U,kPath,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            memory.read32(kOutput,returnedHandle)&&returnedHandle==handleExBase,
            "GetModuleHandleExW resolves UNCHANGED_REFCOUNT without adding a reference");
 result=invoke(memory,stack,dispatcher,freeLibrary,{handleExBase});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==1U&&memory.canExecute(handleExBase+0x1000U,1U),
            "UNCHANGED_REFCOUNT does not add a reference");
 result=invoke(memory,stack,dispatcher,freeLibrary,{handleExBase});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==0U&&!memory.canExecute(handleExBase+0x1000U,1U),
            "normal GetModuleHandleExA reference is released by FreeLibrary");
 ok&=expect(memory.writeBytes(kPath,handleExPathBytes),
            "restores the ANSI path before reloading the module");
 result=invoke(memory,stack,dispatcher,load,{kPath});
 handleExBase=reg(result.state,cpu::Register32::eax);
 ok&=expect(result.completed()&&handleExBase==0x01900000U,
            "reloads the module for FROM_ADDRESS and PIN tests");
 result=invoke(memory,stack,dispatcher,getModuleExA,{0U,kPath,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            memory.read32(kOutput,returnedHandle)&&returnedHandle==handleExBase,
            "GetModuleHandleExA adds a reference for a normal name lookup");
 result=invoke(memory,stack,dispatcher,getModuleExA,{4U,handleExBase+0x1000U,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            memory.read32(kOutput,returnedHandle)&&returnedHandle==handleExBase,
            "GetModuleHandleExA resolves FROM_ADDRESS inside the mapped image");
 result=invoke(memory,stack,dispatcher,getModuleExA,{4U,handleExBase-1U,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorModuleNotFound,
            "GetModuleHandleEx rejects an address before the image base");
 result=invoke(memory,stack,dispatcher,getModuleExA,{4U,handleExBase+0x3000U,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kErrorModuleNotFound,
            "GetModuleHandleEx rejects an address at the image end boundary");
 result=invoke(memory,stack,dispatcher,getModuleExA,{8U,kPath,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kWin32ErrorInvalidParameter,
            "GetModuleHandleEx rejects unsupported flag bits");
 result=invoke(memory,stack,dispatcher,getModuleExA,{3U,kPath,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kWin32ErrorInvalidParameter,
            "GetModuleHandleEx rejects PIN combined with UNCHANGED_REFCOUNT");
 result=invoke(memory,stack,dispatcher,getModuleExA,{0U,kPath,0U});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kWin32ErrorInvalidParameter,
            "GetModuleHandleEx rejects a null output pointer");
 result=invoke(memory,stack,dispatcher,getModuleExA,{0U,0U,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==0U&&
            environment.lastError()==runtime::kWin32ErrorInvalidParameter,
            "GetModuleHandleEx rejects a null module-name pointer");
 result=invoke(memory,stack,dispatcher,getModuleExA,{1U,kPath,kOutput});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            memory.read32(kOutput,returnedHandle)&&returnedHandle==handleExBase,
            "GetModuleHandleEx PIN resolves the module and pins its lifetime");
 result=invoke(memory,stack,dispatcher,freeLibrary,{handleExBase});
 ok&=expect(result.completed()&&reg(result.state,cpu::Register32::eax)==1U&&
            modules.loadedModuleCount()==1U&&memory.canExecute(handleExBase+0x1000U,1U),
            "FreeLibrary cannot unload a module pinned by GetModuleHandleEx");

 ok&=expect(vfs.fileCount()==20U&&vfs.openHandleCount()==0U,
  "keeps all virtual DLL files with no open setup handles");
 return ok?EXIT_SUCCESS:EXIT_FAILURE;
}
