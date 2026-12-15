#include "wincompat/runtime/GuestTlsThread64.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {
bool expect(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main() {
    using namespace wincompat;
    bool ok = true;
    cpu::Memory64 memory(0x20000U);
    constexpr std::uint64_t imageBase = 0x0000000140000000ULL;
    constexpr std::uint64_t tebBase = 0x0000000072000000ULL;
    constexpr std::uint64_t blockBase = 0x0000000073000000ULL;
    constexpr std::uint64_t vectorBase = 0x0000000073100000ULL;

    ok &= expect(memory.map(imageBase, 0x3000U, {true, true, true}) &&
                     memory.map(tebBase, 0x1000U, {true, true, false}),
                 "maps the image and TEB fixtures");
    const std::array<std::uint8_t, 3> templateBytes{0xA1U, 0xB2U, 0xC3U};
    ok &= expect(memory.writeBytes(imageBase + 0x1100U, templateBytes),
                 "writes the module TLS template");
    ok &= expect(memory.write64(imageBase + 0x1200U, imageBase + 0x1000U) &&
                     memory.write64(imageBase + 0x1208U, 0U),
                 "writes a terminated TLS callback array");

    pe::TlsDirectory64 tls{};
    tls.rawDataRva = 0x1100U;
    tls.rawDataSize = 3U;
    tls.addressOfIndexRva = 0x1300U;
    tls.addressOfCallbacksRva = 0x1200U;
    tls.zeroFillSize = 5U;
    tls.callbackRvas = {0x1000U};

    std::vector<runtime::GuestTlsModuleLayout64> modules;
    modules.push_back({"without-tls.dll", imageBase + 0x4000U, false, {}});
    modules.push_back({"with-tls.dll", imageBase, true, tls});
    const std::array<std::uint64_t, 1> blocks{blockBase};

    const auto result = runtime::initializeGuestTlsForThread64(
        memory, tebBase, vectorBase, modules, blocks);
    ok &= expect(result.valid && result.vectorBase == vectorBase &&
                     result.vectorSize == sizeof(std::uint64_t),
                 "publishes one vector slot for the TLS-bearing module");
    ok &= expect(result.blockBases.size() == 1U &&
                     result.blockBases[0U] == blockBase,
                 "returns ownership information for the allocated TLS block");
    ok &= expect(result.callbacks.size() == 1U &&
                     result.callbacks[0U].moduleName == "with-tls.dll" &&
                     result.callbacks[0U].address == imageBase + 0x1000U,
                 "returns TLS callbacks in module and PE callback order");

    std::uint64_t publishedVector = 0U;
    std::uint64_t vectorEntry = 0U;
    std::uint32_t assignedIndex = 99U;
    ok &= expect(memory.read64(tebBase + 0x58U, publishedVector) &&
                     publishedVector == vectorBase &&
                     memory.read64(vectorBase, vectorEntry) &&
                     vectorEntry == blockBase,
                 "publishes the module TLS block through the TEB vector");
    ok &= expect(memory.readBytes(imageBase + 0x1300U,
                     std::span<std::uint8_t>(
                         reinterpret_cast<std::uint8_t*>(&assignedIndex),
                         sizeof(assignedIndex))) && assignedIndex == 0U,
                 "assigns the dense TLS module index into the image");

    cpu::Memory64 rollbackMemory(0x20000U);
    constexpr std::uint64_t rollbackImage = 0x0000000141000000ULL;
    constexpr std::uint64_t rollbackTeb = 0x0000000074000000ULL;
    constexpr std::uint64_t rollbackBlock = 0x0000000075000000ULL;
    constexpr std::uint64_t occupiedVector = 0x0000000075100000ULL;
    ok &= expect(rollbackMemory.map(rollbackImage, 0x3000U,
                                    {true, true, true}) &&
                     rollbackMemory.map(rollbackTeb, 0x1000U,
                                        {true, true, false}) &&
                     rollbackMemory.map(occupiedVector, 0x1000U,
                                        {true, true, false}),
                 "prepares a TLS setup whose vector address is occupied");
    const std::uint32_t originalIndex = 0xAABBCCDDU;
    ok &= expect(rollbackMemory.writeBytes(
                     rollbackImage + 0x1300U,
                     std::span<const std::uint8_t>(
                         reinterpret_cast<const std::uint8_t*>(&originalIndex),
                         sizeof(originalIndex))),
                 "sets a previous TLS index value for rollback verification");
    auto rollbackTls = tls;
    rollbackTls.callbackRvas.clear();
    const std::vector<runtime::GuestTlsModuleLayout64> rollbackModules{
        {"rollback.dll", rollbackImage, true, rollbackTls}};
    const std::array<std::uint64_t, 1> rollbackBlocks{rollbackBlock};
    const auto rollback = runtime::initializeGuestTlsForThread64(
        rollbackMemory, rollbackTeb, occupiedVector,
        rollbackModules, rollbackBlocks);
    std::uint32_t restoredIndex = 0U;
    std::uint64_t unpublishedVector = 1U;
    ok &= expect(!rollback.valid &&
                     !rollbackMemory.canRead(rollbackBlock, 1U) &&
                     rollbackMemory.readBytes(
                         rollbackImage + 0x1300U,
                         std::span<std::uint8_t>(
                             reinterpret_cast<std::uint8_t*>(&restoredIndex),
                             sizeof(restoredIndex))) &&
                     restoredIndex == originalIndex &&
                     rollbackMemory.read64(rollbackTeb + 0x58U,
                                           unpublishedVector) &&
                     unpublishedVector == 0U,
                 "rolls back TLS blocks and index writes when vector publication fails");

    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
