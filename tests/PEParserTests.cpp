#include "wincompat/pe/PEParser.hpp"
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>
namespace {
void writeU16(std::vector<std::uint8_t>& d, std::size_t o, std::uint16_t v) { d[o]=static_cast<std::uint8_t>(v&0xFFU); d[o+1]=static_cast<std::uint8_t>((v>>8U)&0xFFU); }
void writeU32(std::vector<std::uint8_t>& d, std::size_t o, std::uint32_t v) { for(unsigned int i=0;i<4;++i) d[o+i]=static_cast<std::uint8_t>((v>>(i*8U))&0xFFU); }
std::vector<std::uint8_t> makePE(std::uint16_t machine, std::uint16_t magic) {
    std::vector<std::uint8_t> b(0x120,0); b[0]='M'; b[1]='Z'; writeU32(b,0x3C,0x80); b[0x80]='P'; b[0x81]='E'; writeU16(b,0x84,machine); writeU16(b,0x94,0x70); writeU16(b,0x98,magic); return b;
}
bool expect(bool c,const char* m) { if(!c) std::cerr << "FAILED: " << m << '\\n'; return c; }
}
int main() {
    bool ok=true;
    const auto x86=wincompat::pe::inspect(makePE(0x014C,0x010B)); ok &= expect(x86.valid,"recognizes PE32 x86"); ok &= expect(x86.architecture==wincompat::pe::Architecture::x86,"reports x86");
    const auto x64=wincompat::pe::inspect(makePE(0x8664,0x020B)); ok &= expect(x64.valid,"recognizes PE32+ x64"); ok &= expect(x64.architecture==wincompat::pe::Architecture::x64,"reports x64");
    const std::uint8_t invalid[]={0,1,2,3}; const auto bad=wincompat::pe::inspect(invalid); ok &= expect(!bad.valid,"rejects invalid/truncated input");
    return ok?EXIT_SUCCESS:EXIT_FAILURE;
}
