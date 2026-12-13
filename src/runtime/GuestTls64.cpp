#include "wincompat/runtime/GuestTls64.hpp"

#include <limits>
#include <vector>

namespace wincompat::runtime {

GuestTlsBlockResult64 initializeGuestTlsBlock64(
    cpu::Memory64& memory, std::uint64_t imageBase,
    const pe::TlsDirectory64& tls, std::uint64_t blockBase,
    std::uint32_t moduleTlsIndex) {
    const auto fail=[](const char* message) {
        GuestTlsBlockResult64 result{}; result.error=message; return result;
    };
    const auto total=static_cast<std::uint64_t>(tls.rawDataSize)+tls.zeroFillSize;
    if (imageBase==0U || blockBase==0U || total==0U ||
        total>std::numeric_limits<std::size_t>::max() ||
        imageBase>std::numeric_limits<std::uint64_t>::max()-tls.rawDataRva ||
        imageBase>std::numeric_limits<std::uint64_t>::max()-tls.addressOfIndexRva ||
        blockBase>std::numeric_limits<std::uint64_t>::max()-total) {
        return fail("The guest TLS block range or image address is invalid");
    }
    const auto templateAddress=imageBase+tls.rawDataRva;
    const auto indexAddress=imageBase+tls.addressOfIndexRva;
    if ((tls.rawDataSize!=0U &&
         !memory.canRead(templateAddress,tls.rawDataSize)) ||
        !memory.canWrite(indexAddress,sizeof(std::uint32_t))) {
        return fail("The guest TLS template or index slot is not accessible");
    }
    if (!memory.map(blockBase,total,cpu::MemoryPermissions64{true,true,false})) {
        return fail("Could not reserve the guest thread TLS block");
    }
    const auto rollback=[&memory,blockBase,total]() {
        static_cast<void>(memory.unmap(blockBase,total));
    };
    if (tls.rawDataSize!=0U) {
        std::vector<std::uint8_t> templateBytes;
        try { templateBytes.resize(tls.rawDataSize); }
        catch (...) { rollback(); return fail("Could not allocate TLS template staging memory"); }
        if (!memory.readBytes(templateAddress,templateBytes) ||
            !memory.writeBytes(blockBase,templateBytes)) {
            rollback(); return fail("Could not copy the guest TLS initialization template");
        }
    }
    const std::uint8_t indexBytes[4]={
        static_cast<std::uint8_t>(moduleTlsIndex&0xFFU),
        static_cast<std::uint8_t>((moduleTlsIndex>>8U)&0xFFU),
        static_cast<std::uint8_t>((moduleTlsIndex>>16U)&0xFFU),
        static_cast<std::uint8_t>((moduleTlsIndex>>24U)&0xFFU)};
    if (!memory.writeBytes(indexAddress,indexBytes)) {
        rollback(); return fail("Could not publish the guest TLS module index");
    }
    GuestTlsBlockResult64 result{};
    result.valid=true; result.base=blockBase; result.size=total;
    return result;
}

} // namespace wincompat::runtime
