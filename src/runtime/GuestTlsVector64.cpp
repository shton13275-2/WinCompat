#include "wincompat/runtime/GuestTlsVector64.hpp"

#include <limits>
#include <vector>

namespace wincompat::runtime {
namespace {
constexpr std::uint64_t kTebThreadLocalStoragePointerOffset = 0x58U;
constexpr std::uint64_t kPointerSize = sizeof(std::uint64_t);
}

GuestTlsVectorResult64 initializeGuestTlsVector64(
    cpu::Memory64& memory, std::uint64_t tebBase,
    std::uint64_t vectorBase, std::span<const std::uint64_t> moduleTlsBlocks,
    bool storagePreReserved) {
    const auto fail = [](const char* message) {
        GuestTlsVectorResult64 result{};
        result.error = message;
        return result;
    };

    if (tebBase == 0U || vectorBase == 0U || moduleTlsBlocks.empty() ||
        moduleTlsBlocks.size() >
            std::numeric_limits<std::uint64_t>::max() / kPointerSize ||
        tebBase > std::numeric_limits<std::uint64_t>::max() -
            kTebThreadLocalStoragePointerOffset) {
        return fail("The guest TEB or TLS vector range is invalid");
    }

    const auto vectorSize =
        static_cast<std::uint64_t>(moduleTlsBlocks.size()) * kPointerSize;
    if (vectorSize > std::numeric_limits<std::size_t>::max() ||
        vectorBase > std::numeric_limits<std::uint64_t>::max() - vectorSize) {
        return fail("The guest TLS vector size overflows the address space");
    }
    const auto tebSlot = tebBase + kTebThreadLocalStoragePointerOffset;
    if (!memory.canWrite(tebSlot, kPointerSize)) {
        return fail("The TEB TLS-vector slot is not writable");
    }

    std::uint64_t existingVector = 0U;
    if (!memory.read64(tebSlot, existingVector) || existingVector != 0U) {
        return fail("The TEB already has a TLS vector");
    }
    for (const auto block : moduleTlsBlocks) {
        if (block != 0U && !memory.canRead(block, 1U)) {
            return fail("A module TLS block pointer is not readable");
        }
    }

    if (storagePreReserved) {
        if (!memory.canWrite(vectorBase,
                             static_cast<std::size_t>(vectorSize))) {
            return fail("The pre-reserved guest TLS vector is not writable");
        }
    } else if (!memory.map(
                   vectorBase, vectorSize,
                   cpu::MemoryPermissions64{true, true, false})) {
        return fail("Could not reserve the guest thread TLS vector");
    }
    const auto rollback = [&memory, vectorBase, vectorSize,
                           storagePreReserved]() {
        if (!storagePreReserved) {
            static_cast<void>(memory.unmap(vectorBase, vectorSize));
        }
    };

    std::vector<std::uint8_t> bytes;
    try {
        bytes.resize(static_cast<std::size_t>(vectorSize));
    } catch (...) {
        rollback();
        return fail("Could not allocate TLS vector staging memory");
    }
    for (std::size_t index = 0U; index < moduleTlsBlocks.size(); ++index) {
        const auto value = moduleTlsBlocks[index];
        for (std::size_t byte = 0U; byte < kPointerSize; ++byte) {
            bytes[index * kPointerSize + byte] =
                static_cast<std::uint8_t>((value >> (byte * 8U)) & 0xFFU);
        }
    }
    if (!memory.writeBytes(vectorBase, bytes) ||
        !memory.write64(tebSlot, vectorBase)) {
        rollback();
        return fail("Could not publish the guest thread TLS vector");
    }

    GuestTlsVectorResult64 result{};
    result.valid = true;
    result.base = vectorBase;
    result.size = vectorSize;
    return result;
}

} // namespace wincompat::runtime
