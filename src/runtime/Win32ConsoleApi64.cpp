#include "wincompat/runtime/Win32ConsoleApi64.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wincompat::runtime {
namespace {
using cpu::CpuState64;
using cpu::Memory64;
using cpu::Register64;
constexpr std::uint64_t kStride = 16U;
constexpr std::uint64_t kBytes = kConsoleWin32Api64Count * kStride;
constexpr std::uint64_t kMaxUser = 0x00007FFFFFFFFFFFULL;
constexpr std::uint32_t kErrorInvalidParameter = 87U;
constexpr std::uint32_t kErrorNoAccess = 998U;
constexpr std::uint32_t kErrorInsufficientBuffer = 122U;
constexpr std::uint32_t kErrorNoUnicodeTranslation = 1113U;
constexpr std::uint64_t kStdout = UINT64_MAX - 10U;
constexpr std::uint64_t kStderr = UINT64_MAX - 11U;
constexpr std::uint64_t kStdin = UINT64_MAX - 9U;

std::uint64_t arg(const CpuState64& s, std::size_t i) noexcept {
    constexpr std::array<Register64,4> regs{Register64::rcx,Register64::rdx,Register64::r8,Register64::r9};
    return i < 4U ? s.registers[cpu::registerIndex(regs[i])] : 0U;
}
void ret(CpuState64& s, std::uint64_t v) noexcept {
    s.registers[cpu::registerIndex(Register64::rax)] = v;
}
bool write32(Memory64& m, std::uint64_t address, std::uint32_t value) {
    const std::array<std::uint8_t,4U> bytes{
        static_cast<std::uint8_t>(value), static_cast<std::uint8_t>(value >> 8U),
        static_cast<std::uint8_t>(value >> 16U), static_cast<std::uint8_t>(value >> 24U)};
    return m.writeBytes(address, bytes);
}
bool stackArg(const CpuState64& s, Memory64& m, std::uint64_t offset, std::uint64_t& v) {
    const auto rsp=s.registers[cpu::registerIndex(Register64::rsp)];
    return rsp <= kMaxUser-offset && m.read64(rsp+offset,v);
}
bool readUtf8(Memory64& m, std::uint64_t p, std::size_t n, std::string& out) {
    if ((n && (p==0U || !m.canRead(p,n)))) return false;
    std::vector<std::uint8_t> b(n);
    if (n && !m.readBytes(p,b)) return false;
    if (b.empty()) { out.clear(); return true; }
    out.assign(reinterpret_cast<const char*>(b.data()),b.size());
    // Validate canonical UTF-8, excluding overlong forms, surrogates and > U+10FFFF.
    for (std::size_t i=0;i<out.size();) {
        const auto c=static_cast<std::uint8_t>(out[i]);
        std::uint32_t cp=0; std::size_t len=0;
        if(c<0x80U){cp=c;len=1;}
        else if(c>=0xC2U&&c<=0xDFU){cp=c&0x1FU;len=2;}
        else if(c>=0xE0U&&c<=0xEFU){cp=c&0x0FU;len=3;}
        else if(c>=0xF0U&&c<=0xF4U){cp=c&0x07U;len=4;}
        else return false;
        if(i+len>out.size()) return false;
        for(std::size_t j=1;j<len;++j){const auto t=static_cast<std::uint8_t>(out[i+j]);if((t&0xC0U)!=0x80U)return false;cp=(cp<<6U)|(t&0x3FU);}
        if((len==2U&&cp<0x80U)||(len==3U&&cp<0x800U)||(len==4U&&cp<0x10000U)||cp>0x10FFFFU||(cp>=0xD800U&&cp<=0xDFFFU))return false;
        i+=len;
    }
    return true;
}
bool utf8ToUtf16(std::string_view s, std::vector<std::uint16_t>& out) {
    out.clear();
    for(std::size_t i=0;i<s.size();) {
        const auto c=static_cast<std::uint8_t>(s[i]);
        std::uint32_t cp=0;std::size_t n=0;
        if(c<0x80U){cp=c;n=1;}else if(c<0xE0U){cp=c&31U;n=2;}else if(c<0xF0U){cp=c&15U;n=3;}else{cp=c&7U;n=4;}
        for(std::size_t j=1;j<n;++j)cp=(cp<<6U)|(static_cast<std::uint8_t>(s[i+j])&63U);
        if(cp<=0xFFFFU)out.push_back(static_cast<std::uint16_t>(cp));
        else {cp-=0x10000U;out.push_back(static_cast<std::uint16_t>(0xD800U+(cp>>10U)));out.push_back(static_cast<std::uint16_t>(0xDC00U+(cp&0x3FFU)));}
        i+=n;
    }
    return true;
}
bool utf16ToUtf8(const std::vector<std::uint16_t>& in, std::string& out) {
    out.clear();
    for(std::size_t i=0;i<in.size();++i) {
        std::uint32_t cp=in[i];
        if(cp>=0xD800U&&cp<=0xDBFFU){if(i+1U>=in.size()||in[i+1U]<0xDC00U||in[i+1U]>0xDFFFU)return false;cp=0x10000U+((cp-0xD800U)<<10U)+(in[++i]-0xDC00U);}
        else if(cp>=0xDC00U&&cp<=0xDFFFU)return false;
        if(cp<0x80U)out.push_back(static_cast<char>(cp));
        else if(cp<0x800U){out.push_back(static_cast<char>(0xC0U|(cp>>6U)));out.push_back(static_cast<char>(0x80U|(cp&63U)));}
        else if(cp<0x10000U){out.push_back(static_cast<char>(0xE0U|(cp>>12U)));out.push_back(static_cast<char>(0x80U|((cp>>6U)&63U)));out.push_back(static_cast<char>(0x80U|(cp&63U)));}
        else {out.push_back(static_cast<char>(0xF0U|(cp>>18U)));out.push_back(static_cast<char>(0x80U|((cp>>12U)&63U)));out.push_back(static_cast<char>(0x80U|((cp>>6U)&63U)));out.push_back(static_cast<char>(0x80U|(cp&63U)));}
    }
    return true;
}
bool readWide(Memory64& m,std::uint64_t p,std::size_t units,std::vector<std::uint16_t>& out) {
    if(units && (p==0U || units>std::numeric_limits<std::size_t>::max()/2U || !m.canRead(p,units*2U)))return false;
    std::vector<std::uint8_t> bytes(units*2U);
    if(!bytes.empty()&&!m.readBytes(p,bytes))return false;
    out.resize(units);
    for(std::size_t i=0;i<units;++i)out[i]=static_cast<std::uint16_t>(bytes[i*2U]|(static_cast<std::uint16_t>(bytes[i*2U+1U])<<8U));
    return true;
}
bool writeWide(Memory64& m,std::uint64_t p,const std::vector<std::uint16_t>& units) {
    if(units.empty())return true;
    if(p==0U||units.size()>std::numeric_limits<std::size_t>::max()/2U||!m.canWrite(p,units.size()*2U))return false;
    std::vector<std::uint8_t> bytes(units.size()*2U);
    for(std::size_t i=0;i<units.size();++i){bytes[i*2U]=static_cast<std::uint8_t>(units[i]);bytes[i*2U+1U]=static_cast<std::uint8_t>(units[i]>>8U);}
    return m.writeBytes(p,bytes);
}
bool supportedCodePage(std::uint64_t cp) noexcept { return cp==0U||cp==65001U; }
struct Definition { const char* name; GuestApiHandler64 handler; };
} // namespace

Win32ApiInstallResult64 registerConsoleWin32Apis64(
    ApiRegistry& registry, GuestApiDispatcher64& dispatcher, Memory64& memory,
    Win32ApiEnvironment64& environment, std::uint64_t thunkBase) {
    Win32ApiInstallResult64 result{}; result.thunkBase=thunkBase;
    if(thunkBase==0U||thunkBase%kStride!=0U||thunkBase>kMaxUser||kBytes>kMaxUser+1U-thunkBase){result.error="Invalid x64 console API thunk range";return result;}
    constexpr std::array<const char*,kConsoleWin32Api64Count> names{"GetStdHandle","WriteConsoleW","WriteConsoleA","MultiByteToWideChar","WideCharToMultiByte"};
    for(std::size_t i=0;i<names.size();++i){pe::ImportedSymbol s{};s.name=names[i];if(dispatcher.hasHandler(thunkBase+i*kStride)||registry.resolve("kernel32.dll",s).status==ApiLookupStatus::found||registry.resolve("kernelbase.dll",s).status==ApiLookupStatus::found){result.error="Duplicate x64 console API registration";return result;}}
    if(!memory.map(thunkBase,static_cast<std::size_t>(kBytes),{true,true,false})){result.error="Could not map x64 console API thunks";return result;}
    struct Guard{Memory64& m;std::uint64_t b;bool active{true};~Guard(){if(active)static_cast<void>(m.unmap(b,static_cast<std::size_t>(kBytes)));}} guard{memory,thunkBase};
    std::vector<std::uint8_t> code(static_cast<std::size_t>(kBytes),0x90U);
    for(std::size_t i=0;i<names.size();++i){code[i*kStride]=0x0FU;code[i*kStride+1U]=0x0BU;}
    if(!memory.writeBytes(thunkBase,code)||!memory.protect(thunkBase,static_cast<std::size_t>(kBytes),{true,false,true})){result.error="Could not initialize x64 console API thunks";return result;}

    const std::array<Definition,kConsoleWin32Api64Count> defs{{
      {"GetStdHandle",[](CpuState64& s,Memory64&){const auto which=static_cast<std::int32_t>(arg(s,0U));ret(s,which==-10? kStdin:which==-11?kStdout:which==-12?kStderr:0U);return true;}},
      {"WriteConsoleW",[&environment](CpuState64& s,Memory64& m){const auto h=arg(s,0U),p=arg(s,1U),n=arg(s,2U),written=arg(s,3U);std::uint64_t reserved=0U;if((h!=kStdout&&h!=kStderr)||n>1024U*1024U||!stackArg(s,m,0x28U,reserved)||reserved!=0U||(written!=0U&&!m.canWrite(written,4U))){environment.setLastError(kErrorInvalidParameter);ret(s,0U);return true;}std::vector<std::uint16_t> w;std::string u;if(!readWide(m,p,static_cast<std::size_t>(n),w)||!utf16ToUtf8(w,u)){environment.setLastError(kErrorNoUnicodeTranslation);ret(s,0U);return true;}if(!environment.writeStandardOutput(u)){environment.setLastError(kErrorNoAccess);ret(s,0U);return true;}if(written!=0U)static_cast<void>(write32(m,written,static_cast<std::uint32_t>(n)));ret(s,1U);return true;}},
      {"WriteConsoleA",[&environment](CpuState64& s,Memory64& m){const auto h=arg(s,0U),p=arg(s,1U),n=arg(s,2U),written=arg(s,3U);std::uint64_t reserved=0U;std::string u;if((h!=kStdout&&h!=kStderr)||n>1024U*1024U||!stackArg(s,m,0x28U,reserved)||reserved!=0U||(written!=0U&&!m.canWrite(written,4U))||!readUtf8(m,p,static_cast<std::size_t>(n),u)){environment.setLastError(kErrorInvalidParameter);ret(s,0U);return true;}if(!environment.writeStandardOutput(u)){environment.setLastError(kErrorNoAccess);ret(s,0U);return true;}if(written!=0U)static_cast<void>(write32(m,written,static_cast<std::uint32_t>(n)));ret(s,1U);return true;}},
      {"MultiByteToWideChar",[&environment](CpuState64& s,Memory64& m){std::uint64_t dst=0U,cap=0U;if(!stackArg(s,m,0x28U,dst)||!stackArg(s,m,0x30U,cap)){environment.setLastError(kErrorInvalidParameter);ret(s,0U);return true;}const auto cp=arg(s,0U);const auto flags=arg(s,1U);const auto src=arg(s,2U);const auto rawCount=static_cast<std::int32_t>(arg(s,3U));const auto capacity=static_cast<std::int32_t>(cap);if(!supportedCodePage(cp)||(flags!=0U&&flags!=8U)||src==0U||rawCount==0||rawCount < -1||rawCount > 1024*1024||cap>static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())||capacity<0||(dst==0U&&capacity!=0)){environment.setLastError(kErrorInvalidParameter);ret(s,0U);return true;}std::size_t count=0U;if(rawCount<0){for(;count<1024U*1024U;++count){std::uint8_t c=0U;if(src>kMaxUser||src>kMaxUser-count||!m.readBytes(src+count,std::span<std::uint8_t>(&c,1U))){environment.setLastError(kErrorNoAccess);ret(s,0U);return true;}if(c==0U){++count;break;}}if(count==0U||count>=1024U*1024U){environment.setLastError(kErrorInvalidParameter);ret(s,0U);return true;}}else count=static_cast<std::size_t>(rawCount);std::string u;std::vector<std::uint16_t>w;if(!readUtf8(m,src,count,u)||!utf8ToUtf16(u,w)){environment.setLastError(kErrorNoUnicodeTranslation);ret(s,0U);return true;}if(dst==0U){ret(s,w.size());return true;}if(static_cast<std::size_t>(capacity)<w.size()){environment.setLastError(kErrorInsufficientBuffer);ret(s,0U);return true;}if(!writeWide(m,dst,w)){environment.setLastError(kErrorNoAccess);ret(s,0U);return true;}ret(s,w.size());return true;}},
      {"WideCharToMultiByte",[&environment](CpuState64& s,Memory64& m){std::uint64_t dst=0U,cap=0U,defaultChar=0U,usedDefault=0U;if(!stackArg(s,m,0x28U,dst)||!stackArg(s,m,0x30U,cap)||!stackArg(s,m,0x38U,defaultChar)||!stackArg(s,m,0x40U,usedDefault)){environment.setLastError(kErrorInvalidParameter);ret(s,0U);return true;}const auto cp=arg(s,0U);const auto flags=arg(s,1U);const auto src=arg(s,2U);const auto rawCount=static_cast<std::int32_t>(arg(s,3U));const auto capacity=static_cast<std::int32_t>(cap);if(!supportedCodePage(cp)||(flags!=0U&&flags!=0x80U)||src==0U||rawCount==0||rawCount < -1||rawCount > 1024*1024||cap>static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())||capacity<0||(dst==0U&&capacity!=0)||defaultChar!=0U||usedDefault!=0U){environment.setLastError(kErrorInvalidParameter);ret(s,0U);return true;}std::size_t count=0U;if(rawCount<0){for(;count<1024U*1024U;++count){std::vector<std::uint16_t> one;if(src>kMaxUser||count>(kMaxUser-src)/2U||!readWide(m,src+count*2U,1U,one)){environment.setLastError(kErrorNoAccess);ret(s,0U);return true;}if(one[0]==0U){++count;break;}}if(count==0U||count>=1024U*1024U){environment.setLastError(kErrorInvalidParameter);ret(s,0U);return true;}}else count=static_cast<std::size_t>(rawCount);std::vector<std::uint16_t>w;if(!readWide(m,src,count,w)){environment.setLastError(kErrorNoAccess);ret(s,0U);return true;}std::string u;if(!utf16ToUtf8(w,u)){environment.setLastError(kErrorNoUnicodeTranslation);ret(s,0U);return true;}if(dst==0U){ret(s,u.size());return true;}if(static_cast<std::size_t>(capacity)<u.size()){environment.setLastError(kErrorInsufficientBuffer);ret(s,0U);return true;}if(!u.empty()&&!m.writeBytes(dst,std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(u.data()),u.size()))){environment.setLastError(kErrorNoAccess);ret(s,0U);return true;}ret(s,u.size());return true;}}
    }};

    const bool had32=registry.hasModule("kernel32.dll"),hadbase=registry.hasModule("kernelbase.dll");
    std::array<bool,kConsoleWin32Api64Count> da{},a32{},ab{};
    const auto rollback=[&](){for(std::size_t i=0;i<names.size();++i){const auto address=thunkBase+i*kStride;if(da[i])static_cast<void>(dispatcher.unregisterHandler(address));if(a32[i])static_cast<void>(registry.unregisterFunction("kernel32.dll",names[i],address));if(ab[i])static_cast<void>(registry.unregisterFunction("kernelbase.dll",names[i],address));}if(!had32)static_cast<void>(registry.unregisterModuleIfEmpty("kernel32.dll"));if(!hadbase)static_cast<void>(registry.unregisterModuleIfEmpty("kernelbase.dll"));static_cast<void>(memory.unmap(thunkBase,static_cast<std::size_t>(kBytes)));guard.active=false;};
    try{for(std::size_t i=0;i<defs.size();++i){const auto address=thunkBase+i*kStride;da[i]=dispatcher.registerHandler(address,defs[i].handler);if(!da[i])throw 0;a32[i]=registry.registerFunction("kernel32.dll",defs[i].name,address);if(!a32[i])throw 0;ab[i]=registry.registerFunction("kernelbase.dll",defs[i].name,address);if(!ab[i])throw 0;}}catch(...){rollback();result.error="Could not register x64 console API handlers; changes rolled back";return result;}
    guard.active=false;result.success=true;result.apiCount=defs.size();return result;
}
} // namespace wincompat::runtime
