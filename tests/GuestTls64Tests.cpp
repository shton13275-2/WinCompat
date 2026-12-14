#include "wincompat/runtime/GuestTls64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace {
bool expect(bool condition,const char* message) {
    if(!condition)std::cerr<<"FAILED: "<<message<<'\n';
    return condition;
}
}

int main() {
    using namespace wincompat;
    bool ok=true;
    cpu::Memory64 memory(0x10000U);
    constexpr std::uint64_t imageBase=0x0000000140000000ULL;
    constexpr std::uint64_t blockBase=0x0000000073000000ULL;
    ok &= expect(memory.map(imageBase,0x2000U,{true,true,false}),
                 "maps a fixture image for TLS initialization");
    const std::array<std::uint8_t,4> initial{0x11U,0x22U,0x33U,0x44U};
    ok &= expect(memory.writeBytes(imageBase+0x1100U,initial),
                 "writes TLS template bytes into the image");
    pe::TlsDirectory64 tls{};
    tls.rawDataRva=0x1100U; tls.rawDataSize=4U;
    tls.addressOfIndexRva=0x1200U; tls.zeroFillSize=8U;
    const auto result=runtime::initializeGuestTlsBlock64(
        memory,imageBase,tls,blockBase,7U);
    ok &= expect(result.valid&&result.base==blockBase&&result.size==12U,
                 "allocates a thread TLS block including zero-fill bytes");
    std::array<std::uint8_t,12> block{};
    ok &= expect(memory.readBytes(blockBase,block)&&
                     block[0]==0x11U&&block[1]==0x22U&&
                     block[2]==0x33U&&block[3]==0x44U,
                 "copies the module TLS template into the block");
    ok &= expect(block[4]==0U&&block[11]==0U,
                 "keeps the zero-fill tail initialized to zero");
    std::array<std::uint8_t,4> indexBytes{};
    ok &= expect(memory.readBytes(imageBase+0x1200U,indexBytes)&&
                     indexBytes[0]==7U&&indexBytes[1]==0U,
                 "writes the caller-assigned TLS index into the image");
    ok &= expect(memory.unmap(blockBase,result.size),
                 "caller can release the thread TLS block");

    auto invalid=tls; invalid.addressOfIndexRva=0x3000U;
    const auto failed=runtime::initializeGuestTlsBlock64(
        memory,imageBase,invalid,blockBase,9U);
    ok &= expect(!failed.valid&&!memory.canRead(blockBase),
                 "rejects inaccessible TLS index storage without leaking a block");

    pe::TlsDirectory64 emptyTls{};
    emptyTls.addressOfIndexRva = 0x1200U;
    const auto empty = runtime::initializeGuestTlsBlock64(
        memory, imageBase, emptyTls, blockBase, 3U);
    ok &= expect(empty.valid && empty.size == 1U &&
                     memory.canRead(blockBase, 1U),
                 "supports a TLS directory with an empty template and zero-fill");
    ok &= expect(memory.unmap(blockBase, empty.size),
                 "releases an empty-template TLS block");
    return ok?EXIT_SUCCESS:EXIT_FAILURE;
}
