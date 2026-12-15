#include "wincompat/runtime/GuestTlsVector64.hpp"

#include <array>
#include <cstdlib>
#include <iostream>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main() {
    using namespace wincompat;
    bool ok = true;
    cpu::Memory64 memory(0x10000U);
    constexpr std::uint64_t tebBase = 0x0000000072001000ULL;
    constexpr std::uint64_t vectorBase = 0x0000000073000000ULL;
    constexpr std::uint64_t blockA = 0x0000000073100000ULL;
    constexpr std::uint64_t blockB = 0x0000000073101000ULL;

    ok &= expect(memory.map(tebBase, 0x1000U, {true, true, false}),
                 "maps a TEB fixture");
    ok &= expect(memory.map(blockA, 0x1000U, {true, true, false}) &&
                     memory.map(blockB, 0x1000U, {true, true, false}),
                 "maps two module TLS blocks");

    const std::array<std::uint64_t, 3> blocks{blockA, 0U, blockB};
    const auto result = runtime::initializeGuestTlsVector64(
        memory, tebBase, vectorBase, blocks);
    ok &= expect(result.valid && result.base == vectorBase &&
                     result.size == sizeof(blocks),
                 "allocates a vector with one pointer slot per TLS index");

    std::uint64_t publishedVector = 0U;
    std::array<std::uint64_t, 3> entries{};
    ok &= expect(memory.read64(tebBase + 0x58U, publishedVector) &&
                     publishedVector == vectorBase,
                 "publishes the vector through TEB offset 0x58");
    ok &= expect(memory.readBytes(vectorBase,
                    std::span<std::uint8_t>(
                        reinterpret_cast<std::uint8_t*>(entries.data()),
                        sizeof(entries))) &&
                     entries[0] == blockA && entries[1] == 0U &&
                     entries[2] == blockB,
                 "stores module TLS blocks at their assigned indices");

    ok &= expect(memory.unmap(vectorBase, result.size),
                 "caller can release the TLS vector");

    constexpr std::uint64_t occupiedTeb = 0x0000000072002000ULL;
    constexpr std::uint64_t failedVector = 0x0000000073001000ULL;
    ok &= expect(memory.map(occupiedTeb, 0x1000U, {true, true, false}) &&
                     memory.write64(occupiedTeb + 0x58U, 0x12340000U),
                 "prepares a TEB with an existing vector");
    const auto failed = runtime::initializeGuestTlsVector64(
        memory, occupiedTeb, failedVector, blocks);
    ok &= expect(!failed.valid && !memory.canRead(failedVector),
                 "refuses to overwrite an existing TEB vector without leaking");

    const std::array<std::uint64_t, 1> invalidBlock{0x7FFF0000ULL};
    const auto invalid = runtime::initializeGuestTlsVector64(
        memory, tebBase, failedVector, invalidBlock);
    ok &= expect(!invalid.valid && !memory.canRead(failedVector),
                 "rejects inaccessible module TLS blocks before mapping");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
